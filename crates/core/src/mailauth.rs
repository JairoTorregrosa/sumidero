//! Mail authentication published in DNS: SPF (RFC 7208), DMARC
//! (RFC 9989) and DKIM (RFC 6376).
//!
//! No I/O. [`evaluate`] works on the [`Answers`] it is given and either
//! returns the finished [`Report`] or the questions it still needs; the
//! caller resolves those and calls again. The number of rounds is
//! bounded: SPF stops being followed after [`SPF_FOLLOW_LIMIT`] terms.
//!
//! A lookup that failed is never read as "record missing": whatever
//! depends on it is [`Status::Unknown`].

use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};
use std::fmt::Write as _;
use std::net::{Ipv4Addr, Ipv6Addr};

use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::opt::{EdnsCode, EdnsOption};
use hickory_proto::rr::{Name, RData, RecordType};
use serde::Serialize;

/// Selectors tried besides the ones the caller names. DNS cannot list a
/// domain's selectors, so this only covers common provider defaults.
pub const WELL_KNOWN_SELECTORS: &[&str] = &[
    "clk",
    "clk2",
    "default",
    "dkim",
    "google",
    "k1",
    "k2",
    "k3",
    "mail",
    "resend",
    "s1",
    "s2",
    "selector1",
    "selector2",
];

/// RFC 7208 §4.6.4: terms that query DNS, per evaluation.
const SPF_LOOKUP_LIMIT: usize = 10;
/// RFC 7208 §4.6.4: lookups that find nothing.
const SPF_VOID_LIMIT: usize = 2;
/// RFC 7208 §4.6.4: hosts behind one `mx` term.
const SPF_MX_LIMIT: usize = 10;
/// Terms followed before giving up on an exact count: a hostile record
/// must not make the audit send queries without end.
const SPF_FOLLOW_LIMIT: usize = 50;

const SPF_DENY_ALL: &str = "v=spf1 -all";
const DMARC_REJECT: &str = "v=DMARC1; p=reject";

// ── Questions and answers ───────────────────────────────────────────

/// Record types the audit asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Kind {
    Txt,
    Mx,
    A,
    Aaaa,
}

impl Kind {
    fn record_type(self) -> RecordType {
        match self {
            Self::Txt => RecordType::TXT,
            Self::Mx => RecordType::MX,
            Self::A => RecordType::A,
            Self::Aaaa => RecordType::AAAA,
        }
    }
}

/// One DNS question; `name` is lowercase without the final dot.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Question {
    pub name: String,
    pub kind: Kind,
}

impl Question {
    /// The wire query, or why the name cannot be asked.
    pub fn to_message(&self) -> Result<Message, String> {
        let name = Name::from_ascii(format!("{}.", self.name)).map_err(|e| e.to_string())?;
        let mut msg = Message::new(0, MessageType::Query, OpCode::Query);
        msg.add_query(Query::query(name, self.kind.record_type()));
        Ok(msg)
    }
}

/// What DNS said to one [`Question`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// TXT: each record's strings joined. MX: exchange hosts, "" for the
    /// root (null MX). A/AAAA: addresses.
    Records(Vec<String>),
    /// The name exists without records of this type.
    NoData,
    NxDomain,
    /// No trustworthy answer: timeout, SERVFAIL, filtered, truncated…
    Failed(String),
}

pub type Answers = HashMap<Question, Answer>;

/// Extended DNS errors (RFC 8914) by which a filtering resolver says the
/// answer is its own, not the domain's.
fn filtered_by_upstream(response: &Message) -> bool {
    let Some(EdnsOption::Unknown(_, data)) = response
        .edns
        .as_ref()
        .and_then(|e| e.option(EdnsCode::Unknown(15)))
    else {
        return false;
    };
    // 4 forged, 15 blocked, 16 censored, 17 filtered
    matches!(data.as_slice(), [0, 4 | 15 | 16 | 17, ..])
}

impl Answer {
    /// Read an upstream's response to a question of this `kind`.
    #[must_use]
    pub fn from_message(kind: Kind, response: &Message) -> Self {
        if filtered_by_upstream(response) {
            return Self::Failed(
                "an upstream filters this name and answered with its own data".into(),
            );
        }
        if response.metadata.truncation {
            return Self::Failed("truncated answer".into());
        }
        match response.metadata.response_code {
            ResponseCode::NoError => {}
            ResponseCode::NXDomain => {
                let has_soa = response
                    .authorities
                    .iter()
                    .any(|r| r.record_type() == RecordType::SOA);
                return if has_soa {
                    Self::NxDomain
                } else {
                    // RFC 2308 wants the zone's SOA here; filtering
                    // resolvers omit it on the names they block.
                    Self::Failed(
                        "NXDOMAIN without the zone's SOA, as sent by resolvers that block a name"
                            .into(),
                    )
                };
            }
            other => return Self::Failed(format!("upstream answered {other}")),
        }
        let mut records = Vec::new();
        for record in &response.answers {
            if record.record_type() != kind.record_type() {
                continue; // CNAMEs on the way, RRSIGs
            }
            records.push(match &record.data {
                RData::TXT(txt) => String::from_utf8_lossy(&txt.txt_data.concat()).into_owned(),
                RData::MX(mx) => normalize(&mx.exchange.to_ascii()),
                RData::A(a) => a.to_string(),
                RData::AAAA(a) => a.to_string(),
                _ => return Self::Failed("malformed record in the answer".into()),
            });
        }
        if records.is_empty() {
            Self::NoData
        } else {
            Self::Records(records)
        }
    }
}

/// Lowercase, no final dot.
#[must_use]
pub fn normalize(name: &str) -> String {
    name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase()
}

/// Whether `name` (normalized) can be asked as a host-like DNS name.
#[must_use]
pub fn valid_name(name: &str) -> bool {
    name.len() <= 253
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
}

/// The answers so far, collecting what is still missing.
struct Lookups<'a> {
    answers: &'a Answers,
    missing: RefCell<BTreeSet<Question>>,
}

impl Lookups<'_> {
    fn get(&self, name: &str, kind: Kind) -> Answer {
        let question = Question {
            name: normalize(name),
            kind,
        };
        if let Some(answer) = self.answers.get(&question) {
            return answer.clone();
        }
        self.missing.borrow_mut().insert(question);
        // Never seen by the caller: a report with missing answers is
        // discarded.
        Answer::Failed("pending".into())
    }
}

// ── Report ──────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Pass,
    Warn,
    Fail,
    /// Could not be verified; says nothing about the domain.
    Unknown,
}

impl Status {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Warn => "warn",
            Self::Fail => "fail",
            Self::Unknown => "unknown",
        }
    }
}

/// A record to publish, replacing the one of the same kind at `name`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Publish {
    pub name: String,
    #[serde(rename = "type")]
    pub rtype: &'static str,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub check: String,
    pub status: Status,
    /// What DNS returned.
    pub observed: String,
    /// What it means.
    pub detail: String,
    /// Only when one exact record is the fix.
    pub publish: Option<Publish>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    pub domain: String,
    pub findings: Vec<Finding>,
    pub dkim_selectors_tried: Vec<String>,
}

impl Report {
    #[must_use]
    pub fn count(&self, status: Status) -> usize {
        self.findings.iter().filter(|f| f.status == status).count()
    }

    fn add(
        &mut self,
        check: &str,
        status: Status,
        observed: impl Into<String>,
        detail: impl Into<String>,
    ) -> &mut Finding {
        self.findings.push(Finding {
            check: check.into(),
            status,
            observed: observed.into(),
            detail: detail.into(),
            publish: None,
        });
        self.findings.last_mut().expect("just pushed")
    }
}

/// Outcome of one [`evaluate`] round.
#[derive(Debug)]
pub enum Step {
    /// Resolve these, add them to the answers, call again.
    Need(Vec<Question>),
    Done(Report),
}

/// Audit `domain`. Both `domain` and `selectors` must be normalized and
/// satisfy [`valid_name`].
#[must_use]
pub fn evaluate(domain: &str, selectors: &[String], answers: &Answers) -> Step {
    let look = Lookups {
        answers,
        missing: RefCell::default(),
    };
    let mut report = Report {
        domain: domain.to_owned(),
        findings: Vec::new(),
        dkim_selectors_tried: Vec::new(),
    };
    let mx = look.get(domain, Kind::Mx);
    if mx == Answer::NxDomain {
        report.add(
            "domain",
            Status::Unknown,
            "NXDOMAIN",
            "the upstreams say this domain does not exist: check the spelling, or whether an \
             upstream in the config blocks it; nothing else was checked",
        );
        return Step::Done(report);
    }
    let mail = check_mx(&mx, &mut report);
    let silent = check_spf(domain, mail, &look, &mut report);
    check_dmarc(domain, silent, &look, &mut report);
    check_dkim(domain, selectors, silent, &look, &mut report);

    let missing = look.missing.into_inner();
    if missing.is_empty() {
        Step::Done(report)
    } else {
        Step::Need(missing.into_iter().collect())
    }
}

// ── MX ──────────────────────────────────────────────────────────────

/// What the MX answer says about the domain's mail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mx {
    Hosts,
    /// Says nothing about sending: an app can send as the domain through
    /// a provider, and without MX even delivery falls back to the address
    /// record (RFC 5321 section 5.1).
    Missing,
    /// Null MX (RFC 7505): the domain declares that it has no mail.
    Null,
    Unverified,
}

fn check_mx(mx: &Answer, report: &mut Report) -> Mx {
    match mx {
        Answer::Failed(why) => {
            report.add(
                "mx",
                Status::Unknown,
                format!("lookup failed: {why}"),
                "cannot tell whether this domain takes mail",
            );
            Mx::Unverified
        }
        Answer::NoData | Answer::NxDomain => {
            report.add(
                "mx",
                Status::Pass,
                "no MX record",
                "it may still send mail through a provider",
            );
            Mx::Missing
        }
        Answer::Records(hosts) if hosts.iter().all(String::is_empty) => {
            report.add(
                "mx",
                Status::Pass,
                "null MX (.)",
                "the domain declares that it takes no mail",
            );
            Mx::Null
        }
        Answer::Records(hosts) if hosts.iter().any(String::is_empty) => {
            report.add(
                "mx",
                Status::Fail,
                hosts
                    .iter()
                    .map(|h| if h.is_empty() { "." } else { h })
                    .collect::<Vec<_>>()
                    .join(", "),
                "a null MX must be the only MX record (RFC 7505)",
            );
            Mx::Hosts
        }
        Answer::Records(hosts) => {
            report.add(
                "mx",
                Status::Pass,
                hosts.join(", "),
                "the domain takes mail",
            );
            Mx::Hosts
        }
    }
}

// ── SPF ─────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Qualifier {
    Pass,
    Fail,
    SoftFail,
    Neutral,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Mechanism {
    All,
    Include(String),
    A(Option<String>),
    Mx(Option<String>),
    Ptr,
    Exists(String),
    /// Text and prefix length.
    Ip(String, u8),
}

#[derive(Debug, Default)]
struct Spf {
    terms: Vec<(Qualifier, Mechanism)>,
    redirect: Option<String>,
}

impl Spf {
    /// The terms that count: everything before `all`.
    fn active(&self) -> impl Iterator<Item = &(Qualifier, Mechanism)> {
        self.terms.iter().take_while(|(_, m)| *m != Mechanism::All)
    }

    fn all(&self) -> Option<Qualifier> {
        self.terms
            .iter()
            .find(|(_, m)| *m == Mechanism::All)
            .map(|(q, _)| *q)
    }

    /// Ignored when the record has `all` (RFC 7208 §6.1).
    fn active_redirect(&self) -> Option<&str> {
        if self.all().is_some() {
            None
        } else {
            self.redirect.as_deref()
        }
    }

    /// Whether the record names any sender at all, as opposed to a bare
    /// `v=spf1 -all`.
    fn names_senders(&self) -> bool {
        self.active().next().is_some() || self.active_redirect().is_some()
    }
}

/// `v=spf1` followed by a space or the end (RFC 7208 §4.5).
fn is_spf(txt: &str) -> bool {
    txt.split(' ')
        .next()
        .is_some_and(|v| v.eq_ignore_ascii_case("v=spf1"))
}

/// Cut a trailing `/cidr` or `//cidr` off `spec`, whose length must not
/// exceed `max`.
fn cut_cidr(spec: &str, separator: &str, max: u8) -> Result<(String, Option<u8>), String> {
    let Some((head, digits)) = spec.rsplit_once(separator) else {
        return Ok((spec.to_owned(), None));
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Ok((spec.to_owned(), None)); // a slash inside a macro
    }
    match digits.parse::<u8>() {
        Ok(n) if n <= max => Ok((head.to_owned(), Some(n))),
        _ => Err(format!("prefix length /{digits} is out of range")),
    }
}

fn domain_spec(spec: &str, term: &str) -> Result<String, String> {
    if spec.is_empty() {
        return Err(format!("`{term}` needs a domain"));
    }
    if !valid_macros(spec) {
        return Err(format!("`{term}` has a malformed macro"));
    }
    if !spec.contains('%') && !valid_name(&normalize(spec)) {
        return Err(format!("`{term}` does not name a valid domain"));
    }
    Ok(spec.to_owned())
}

/// RFC 7208 section 7.1: `%%`, `%_`, `%-`, or `%{` letter, digits, an
/// optional `r`, delimiters `}`. Any other `%` is a permerror.
fn valid_macros(spec: &str) -> bool {
    let mut parts = spec.split('%');
    parts.next();
    while let Some(part) = parts.next() {
        if part.is_empty() {
            // `%%`: what follows is literal text.
            if parts.next().is_none() {
                return false;
            }
            continue;
        }
        if part.starts_with(['_', '-']) {
            continue;
        }
        let Some((body, _)) = part.strip_prefix('{').and_then(|p| p.split_once('}')) else {
            return false;
        };
        let Some(rest) =
            body.strip_prefix(|c: char| "slodiphcrtv".contains(c.to_ascii_lowercase()))
        else {
            return false;
        };
        let digits = rest.trim_start_matches(|c: char| c.is_ascii_digit());
        let zero = digits.len() < rest.len()
            && rest[..rest.len() - digits.len()].bytes().all(|b| b == b'0');
        let delimiters = digits.strip_prefix(['r', 'R']).unwrap_or(digits);
        if zero || !delimiters.chars().all(|c| ".-+,/_=".contains(c)) {
            return false;
        }
    }
    true
}

fn parse_mechanism(term: &str) -> Result<Mechanism, String> {
    let split = term.find([':', '/']).unwrap_or(term.len());
    let (name, rest) = term.split_at(split);
    let name = name.to_ascii_lowercase();
    let argument = rest.strip_prefix(':');
    match name.as_str() {
        "all" if rest.is_empty() => Ok(Mechanism::All),
        "include" | "exists" => {
            let spec = domain_spec(argument.unwrap_or(""), term)?;
            Ok(if name == "include" {
                Mechanism::Include(spec)
            } else {
                Mechanism::Exists(spec)
            })
        }
        "ptr" => {
            if !rest.is_empty() {
                domain_spec(argument.unwrap_or(""), term)?;
            }
            Ok(Mechanism::Ptr)
        }
        "a" | "mx" => {
            let (spec, _) = cut_cidr(rest, "//", 128)?;
            let (spec, _) = cut_cidr(&spec, "/", 32)?;
            let target = if spec.is_empty() {
                None
            } else {
                Some(domain_spec(spec.strip_prefix(':').unwrap_or(""), term)?)
            };
            Ok(if name == "a" {
                Mechanism::A(target)
            } else {
                Mechanism::Mx(target)
            })
        }
        "ip4" | "ip6" => {
            let max = if name == "ip4" { 32 } else { 128 };
            let (address, prefix) = cut_cidr(argument.unwrap_or(""), "/", max)?;
            let valid = if name == "ip4" {
                address.parse::<Ipv4Addr>().is_ok()
            } else {
                address.parse::<Ipv6Addr>().is_ok()
            };
            if !valid {
                return Err(format!("`{term}` is not a valid address"));
            }
            Ok(Mechanism::Ip(term.to_owned(), prefix.unwrap_or(max)))
        }
        _ => Err(format!("`{term}` is not an SPF term")),
    }
}

/// Parse a record for which [`is_spf`] holds. A syntax error anywhere is
/// a permerror for the whole record (RFC 7208 §4.6).
fn parse_spf(txt: &str) -> Result<Spf, String> {
    let mut spf = Spf::default();
    let mut has_exp = false;
    for term in txt.split(' ').skip(1).filter(|t| !t.is_empty()) {
        if !term.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(format!("`{term}` has characters SPF does not allow"));
        }
        let modifier = term
            .split_once('=')
            .filter(|(name, _)| !name.contains([':', '/']));
        if let Some((name, value)) = modifier {
            let mut chars = name.bytes();
            if !chars.next().is_some_and(|b| b.is_ascii_alphabetic())
                || !chars.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            {
                return Err(format!("`{term}` is not an SPF term"));
            }
            if name.eq_ignore_ascii_case("redirect") {
                let target = domain_spec(value, term)?;
                if spf.redirect.replace(target).is_some() {
                    return Err("`redirect=` appears twice".into());
                }
            } else if name.eq_ignore_ascii_case("exp") && std::mem::replace(&mut has_exp, true) {
                return Err("`exp=` appears twice".into());
            }
            continue;
        }
        let (qualifier, body) = match term.as_bytes()[0] {
            b'+' => (Qualifier::Pass, &term[1..]),
            b'-' => (Qualifier::Fail, &term[1..]),
            b'~' => (Qualifier::SoftFail, &term[1..]),
            b'?' => (Qualifier::Neutral, &term[1..]),
            _ => (Qualifier::Pass, term),
        };
        spf.terms.push((qualifier, parse_mechanism(body)?));
    }
    Ok(spf)
}

/// How a record treats a sender nothing matched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Terminal {
    All(Qualifier),
    /// No `all`, no `redirect=`: neutral (RFC 7208 §4.7).
    Implicit,
    /// The `redirect=` target gave no usable record.
    Broken,
    /// The `redirect=` target could not be looked up.
    Unverified,
}

/// A worst-case walk of an SPF record: every term before `all`, as for a
/// sender that none of them matches.
struct Walk<'a> {
    look: &'a Lookups<'a>,
    stack: Vec<String>,
    lookups: usize,
    voids: Vec<String>,
    /// `a` terms with addresses in one family only: void for a sender on
    /// the other, IPv4 or IPv6.
    voids_v4: Vec<String>,
    voids_v6: Vec<String>,
    /// `mx` terms, whose hosts' own addresses are not looked up.
    mx_hosts: bool,
    /// Certain permerrors.
    errors: Vec<String>,
    /// Records behind `include`/`redirect=` that could not be read.
    unread: Vec<String>,
    /// Terms whose lookup failed: void or not, nobody knows.
    void_unchecked: Vec<String>,
    /// Terms whose name depends on the sender: each adds at most one
    /// void lookup.
    per_sender: Vec<String>,
    /// Terms that let the whole internet pass.
    open: Vec<String>,
    /// Terms that would, had their lookup not failed.
    maybe_open: Vec<String>,
    ptr: bool,
}

impl<'a> Walk<'a> {
    fn new(look: &'a Lookups<'a>) -> Self {
        Self {
            look,
            stack: Vec::new(),
            lookups: 0,
            voids: Vec::new(),
            voids_v4: Vec::new(),
            voids_v6: Vec::new(),
            mx_hosts: false,
            errors: Vec::new(),
            unread: Vec::new(),
            void_unchecked: Vec::new(),
            per_sender: Vec::new(),
            open: Vec::new(),
            maybe_open: Vec::new(),
            ptr: false,
        }
    }

    /// Count a term that queries DNS; false once too many were followed.
    fn count(&mut self) -> bool {
        self.lookups += 1;
        self.lookups <= SPF_FOLLOW_LIMIT
    }

    /// `grants`: a pass here is a pass for the audited domain.
    fn record(&mut self, domain: &str, spf: &Spf, grants: bool) -> Terminal {
        self.stack.push(domain.to_owned());
        for (qualifier, mechanism) in spf.active() {
            let grants = grants && *qualifier == Qualifier::Pass;
            let queries = !matches!(mechanism, Mechanism::Ip(..) | Mechanism::All);
            if queries && !self.count() {
                break;
            }
            match mechanism {
                Mechanism::Include(spec) => {
                    if let Ok((target, sub)) = self.fetch(domain, spec, "include:") {
                        self.record(&target, &sub, grants);
                    }
                }
                Mechanism::A(spec) => self.address(domain, spec.as_deref(), "a", true),
                Mechanism::Exists(spec) => {
                    self.address(domain, Some(spec), "exists", false);
                    // A name that does not depend on the sender matches
                    // for all of them.
                    if grants && let Some(target) = expand(spec, domain) {
                        match self.look.get(&target, Kind::A) {
                            Answer::Records(_) => {
                                self.open.push(format!("`exists:{target}` in {domain}"));
                            }
                            Answer::Failed(_) => {
                                self.maybe_open.push(format!("exists:{target}"));
                            }
                            Answer::NoData | Answer::NxDomain => {}
                        }
                    }
                }
                Mechanism::Mx(spec) => self.mx(domain, spec.as_deref()),
                Mechanism::Ptr => self.ptr = true,
                Mechanism::Ip(text, 0) if grants => {
                    self.open.push(format!("`{text}` in {domain}"));
                }
                Mechanism::Ip(..) | Mechanism::All => {}
            }
        }
        if grants && spf.all() == Some(Qualifier::Pass) {
            self.open.push(format!("`+all` in {domain}"));
        }
        let terminal = match (spf.all(), spf.active_redirect()) {
            (Some(qualifier), _) => Terminal::All(qualifier),
            (None, None) => Terminal::Implicit,
            (None, Some(spec)) => {
                if self.count() {
                    match self.fetch(domain, spec, "redirect=") {
                        Ok((target, sub)) => self.record(&target, &sub, grants),
                        Err(terminal) => terminal,
                    }
                } else {
                    Terminal::Unverified
                }
            }
        };
        self.stack.pop();
        terminal
    }

    /// The SPF record that `include:` or `redirect=` points at.
    fn fetch(&mut self, domain: &str, spec: &str, via: &str) -> Result<(String, Spf), Terminal> {
        let Some(target) = expand(spec, domain) else {
            self.unread
                .push(format!("{via}{spec} (depends on the sender)"));
            return Err(Terminal::Unverified);
        };
        if self.stack.contains(&target) {
            self.errors.push(format!("{via}{target} loops back"));
            return Err(Terminal::Broken);
        }
        let records: Vec<String> = match self.look.get(&target, Kind::Txt) {
            Answer::Failed(why) => {
                self.unread.push(format!("{via}{target} ({why})"));
                return Err(Terminal::Unverified);
            }
            Answer::NoData | Answer::NxDomain => {
                self.voids.push(format!("{via}{target}"));
                Vec::new()
            }
            Answer::Records(txts) => txts.into_iter().filter(|t| is_spf(t)).collect(),
        };
        let parsed = match records.as_slice() {
            [] => Err("has no SPF record".to_owned()),
            [one] => parse_spf(one),
            many => Err(format!("has {} SPF records", many.len())),
        };
        match parsed {
            Ok(spf) => Ok((target, spf)),
            Err(why) => {
                self.errors.push(format!("{via}{target}: {why}"));
                Err(Terminal::Broken)
            }
        }
    }

    /// `a` and `exists`: void when the name has no address. `a` asks
    /// for the sender's family, so only a name without either is void
    /// for everyone; `exists` always asks for A.
    fn address(&mut self, domain: &str, spec: Option<&str>, term: &str, v6: bool) {
        let Some(target) = spec.map_or(Some(domain.to_owned()), |s| expand(s, domain)) else {
            self.per_sender
                .push(format!("{term}:{}", spec.unwrap_or_default()));
            return;
        };
        let mut answers = vec![self.look.get(&target, Kind::A)];
        if v6 {
            answers.push(self.look.get(&target, Kind::Aaaa));
        }
        if answers.iter().any(|a| matches!(a, Answer::Records(_))) {
            for (answer, list) in answers.iter().zip([&mut self.voids_v4, &mut self.voids_v6]) {
                match answer {
                    Answer::Records(_) => {}
                    Answer::NoData | Answer::NxDomain => list.push(format!("{term}:{target}")),
                    Answer::Failed(_) => self.void_unchecked.push(format!("{term}:{target}")),
                }
            }
            return;
        }
        let list = if answers.iter().any(|a| matches!(a, Answer::Failed(_))) {
            &mut self.void_unchecked
        } else {
            &mut self.voids
        };
        list.push(format!("{term}:{target}"));
    }

    fn mx(&mut self, domain: &str, spec: Option<&str>) {
        let Some(target) = spec.map_or(Some(domain.to_owned()), |s| expand(s, domain)) else {
            self.per_sender
                .push(format!("mx:{}", spec.unwrap_or_default()));
            return;
        };
        match self.look.get(&target, Kind::Mx) {
            Answer::Failed(_) => self.void_unchecked.push(format!("mx:{target}")),
            Answer::NoData | Answer::NxDomain => self.voids.push(format!("mx:{target}")),
            Answer::Records(hosts) if hosts.len() > SPF_MX_LIMIT => {
                self.errors.push(format!(
                    "mx:{target} has {} hosts, over the limit of {SPF_MX_LIMIT}",
                    hosts.len()
                ));
            }
            Answer::Records(_) => self.mx_hosts = true,
        }
    }
}

/// Expand the one macro that does not depend on the sender, `%{d}`.
/// `None` when others remain or the result is not a usable name.
fn expand(spec: &str, domain: &str) -> Option<String> {
    let name = normalize(&spec.replace("%{d}", domain));
    valid_name(&name).then_some(name)
}

/// Returns whether the domain is silent: it takes no mail and its SPF
/// names no sender, so denying everything cannot break its mail.
fn check_spf(domain: &str, mx: Mx, look: &Lookups<'_>, report: &mut Report) -> bool {
    let no_mail = mx == Mx::Null;
    let deny_all = || {
        Some(Publish {
            name: domain.to_owned(),
            rtype: "TXT",
            value: SPF_DENY_ALL.into(),
        })
    };
    let records: Vec<String> = match look.get(domain, Kind::Txt) {
        Answer::Failed(why) => {
            report.add(
                "spf.record",
                Status::Unknown,
                format!("lookup failed: {why}"),
                "SPF could not be checked",
            );
            return false;
        }
        Answer::NxDomain => {
            // The MX answer said the name exists.
            report.add(
                "spf.record",
                Status::Unknown,
                "NXDOMAIN for TXT, but not for MX",
                "the upstreams contradict each other; SPF could not be checked",
            );
            return false;
        }
        Answer::NoData => Vec::new(),
        Answer::Records(txts) => txts.into_iter().filter(|t| is_spf(t)).collect(),
    };
    let record = match records.as_slice() {
        [] => {
            let finding = report.add(
                "spf.record",
                Status::Fail,
                "no v=spf1 record",
                "receivers cannot tell which servers may send for this domain",
            );
            if no_mail {
                finding.detail += "; it has no mail, so deny every sender";
                finding.publish = deny_all();
            } else {
                finding.detail += "; list your senders and end the record with -all or ~all, or \
                                   publish only -all if nothing ever sends as this domain";
            }
            return no_mail;
        }
        [one] => one,
        many => {
            report.add(
                "spf.record",
                Status::Fail,
                many.join(" | "),
                format!(
                    "{} SPF records are a permerror: merge them into one",
                    many.len()
                ),
            );
            return false;
        }
    };
    let spf = match parse_spf(record) {
        Ok(spf) => spf,
        Err(why) => {
            report.add(
                "spf.record",
                Status::Fail,
                record,
                format!("permerror, receivers ignore the record: {why}"),
            );
            return false;
        }
    };
    let mut walk = Walk::new(look);
    let terminal = walk.record(domain, &spf, true);
    // Without MX, `-all` and no senders is the domain's own word that it
    // sends nothing.
    let declared = no_mail || (mx == Mx::Missing && terminal == Terminal::All(Qualifier::Fail));
    let silent = declared && !spf.names_senders();

    report_spf_record(record, &walk, report);
    let finding = report_spf_all(terminal, &walk, report);
    if silent && finding.status != Status::Fail && terminal != Terminal::All(Qualifier::Fail) {
        finding.status = Status::Warn;
        finding.detail = "the domain has no mail: deny every sender with -all".into();
    }
    if silent && finding.status != Status::Pass {
        finding.publish = deny_all();
    } else if no_mail && !silent {
        if finding.status == Status::Pass {
            finding.status = Status::Warn;
        }
        let _ = write!(
            finding.detail,
            "; the domain has a null MX but SPF names senders: if it sends no mail, publish \
             `{SPF_DENY_ALL}` instead"
        );
    }
    report_spf_limits(&walk, report);
    silent
}

fn report_spf_record(record: &str, walk: &Walk<'_>, report: &mut Report) {
    let (status, detail) = if !walk.errors.is_empty() {
        (
            Status::Fail,
            format!(
                "permerror for a sender that reaches the broken part: {}",
                walk.errors.join("; ")
            ),
        )
    } else if !walk.unread.is_empty() {
        (
            Status::Unknown,
            format!(
                "the record is valid, but these parts could not be read: {}",
                walk.unread.join("; ")
            ),
        )
    } else if walk.ptr {
        (
            Status::Warn,
            "valid, but `ptr` is slow, unreliable and must not be used (RFC 7208 §5.5)".into(),
        )
    } else {
        (
            Status::Pass,
            "exactly one record, valid with everything it includes".into(),
        )
    };
    report.add("spf.record", status, record, detail);
}

fn report_spf_all<'r>(
    terminal: Terminal,
    walk: &Walk<'_>,
    report: &'r mut Report,
) -> &'r mut Finding {
    if !walk.open.is_empty() {
        return report.add(
            "spf.all",
            Status::Fail,
            walk.open.join(", "),
            "every server on the internet passes SPF as this domain",
        );
    }
    let (status, observed, detail) = match terminal {
        Terminal::All(Qualifier::Fail) => (Status::Pass, "-all", "other senders are rejected"),
        Terminal::All(Qualifier::SoftFail) => (
            Status::Pass,
            "~all",
            "other senders softfail: DMARC decides what happens to them",
        ),
        // `+all` normally shows up in `open`; it does not when the walk
        // stopped early.
        Terminal::All(Qualifier::Pass) => (Status::Fail, "+all", "every sender passes"),
        Terminal::All(Qualifier::Neutral) => (
            Status::Fail,
            "?all",
            "neutral: other senders are treated as if there were no SPF",
        ),
        Terminal::Implicit => (
            Status::Fail,
            "no `all` and no `redirect=`",
            "ends as ?all: other senders are treated as if there were no SPF",
        ),
        Terminal::Broken => (
            Status::Fail,
            "the `redirect=` target has no usable SPF record",
            "permerror: other senders are not rejected",
        ),
        Terminal::Unverified => (
            Status::Unknown,
            "the `redirect=` target could not be read",
            "cannot tell how other senders are treated",
        ),
    };
    // A failure already known stays a failure, whatever the lost lookup says.
    if status != Status::Fail && !walk.maybe_open.is_empty() {
        return report.add(
            "spf.all",
            Status::Unknown,
            format!("lookup failed for {}", walk.maybe_open.join(", ")),
            "if the name exists, every server on the internet passes SPF as this domain",
        );
    }
    report.add("spf.all", status, observed, detail)
}

fn report_spf_limits(walk: &Walk<'_>, report: &mut Report) {
    let partial = !walk.unread.is_empty() || !walk.errors.is_empty();
    let n = walk.lookups;
    if n > SPF_LOOKUP_LIMIT {
        let observed = if n > SPF_FOLLOW_LIMIT {
            format!("more than {SPF_FOLLOW_LIMIT} DNS lookups")
        } else if partial {
            format!("at least {n} DNS lookups")
        } else {
            format!("{n} DNS lookups")
        };
        report.add(
            "spf.lookups",
            Status::Fail,
            observed,
            format!(
                "over the limit of {SPF_LOOKUP_LIMIT}: permerror for a sender not matched \
                 before it; remove or flatten includes"
            ),
        );
    } else if partial {
        report.add(
            "spf.lookups",
            Status::Unknown,
            format!("at least {n} DNS lookups"),
            "part of the record could not be followed, so the total is not known",
        );
    } else {
        report.add(
            "spf.lookups",
            Status::Pass,
            format!("{n} DNS lookups"),
            format!("within the limit of {SPF_LOOKUP_LIMIT}"),
        );
    }

    report_spf_voids(walk, report);
    if walk.mx_hosts
        && let Some(voids) = report.findings.last_mut()
    {
        voids.detail += "; whether the hosts behind `mx` terms have addresses was not checked";
    }
}

fn report_spf_voids(walk: &Walk<'_>, report: &mut Report) {
    let voids = walk.voids.len();
    let (family, one_family) = if walk.voids_v6.len() >= walk.voids_v4.len() {
        ("IPv6", &walk.voids_v6)
    } else {
        ("IPv4", &walk.voids_v4)
    };
    let observed = if voids == 0 {
        "no void lookups".to_owned()
    } else {
        format!("{voids} void lookups: {}", walk.voids.join(", "))
    };
    if voids > SPF_VOID_LIMIT {
        report.add(
            "spf.void_lookups",
            Status::Fail,
            observed,
            format!("over the limit of {SPF_VOID_LIMIT}: receivers may return permerror"),
        );
    } else if voids + one_family.len() > SPF_VOID_LIMIT {
        report.add(
            "spf.void_lookups",
            Status::Warn,
            observed,
            format!(
                "a sender on {family} finds no address at {} more, over the limit of \
                 {SPF_VOID_LIMIT}: receivers may return permerror for it; use ip4: or ip6: instead",
                one_family.join(", ")
            ),
        );
    } else if !walk.unread.is_empty()
        || !walk.void_unchecked.is_empty()
        || voids + one_family.len() + walk.per_sender.len() > SPF_VOID_LIMIT
        || walk.lookups > SPF_FOLLOW_LIMIT
    {
        let mut unchecked = walk.unread.clone();
        unchecked.extend(walk.void_unchecked.iter().cloned());
        unchecked.extend(walk.per_sender.iter().cloned());
        report.add(
            "spf.void_lookups",
            Status::Unknown,
            observed,
            format!("not every term could be checked: {}", unchecked.join(", ")),
        );
    } else if voids > 0 {
        report.add(
            "spf.void_lookups",
            Status::Warn,
            observed,
            "these names have no records: remove them",
        );
    } else {
        report.add(
            "spf.void_lookups",
            Status::Pass,
            observed,
            if walk.per_sender.is_empty() {
                format!("within the limit of {SPF_VOID_LIMIT}")
            } else {
                format!(
                    "within the limit of {SPF_VOID_LIMIT} even if these, which depend on the \
                     sender, find nothing: {}",
                    walk.per_sender.join(", ")
                )
            },
        );
    }
}

// ── Tag lists (DMARC, DKIM) ─────────────────────────────────────────

/// `tag=value; tag=value` (RFC 6376 §3.2).
struct Tags {
    tags: Vec<(String, String)>,
    /// Pieces without `=`.
    malformed: Vec<String>,
}

impl Tags {
    fn parse(txt: &str) -> Self {
        let mut tags = Vec::new();
        let mut malformed = Vec::new();
        for piece in txt.split(';').map(str::trim).filter(|p| !p.is_empty()) {
            match piece.split_once('=') {
                Some((tag, value)) => {
                    tags.push((tag.trim_end().to_owned(), value.trim_start().to_owned()));
                }
                None => malformed.push(piece.to_owned()),
            }
        }
        Self { tags, malformed }
    }

    fn get(&self, tag: &str) -> Option<&str> {
        self.tags
            .iter()
            .find(|(t, _)| t == tag)
            .map(|(_, v)| v.as_str())
    }

    fn repeated(&self) -> Option<&str> {
        self.tags
            .iter()
            .enumerate()
            .find(|(i, (tag, _))| self.tags[..*i].iter().any(|(t, _)| t == tag))
            .map(|(_, (tag, _))| tag.as_str())
    }
}

// ── DMARC ───────────────────────────────────────────────────────────

fn is_dmarc(txt: &str) -> bool {
    txt.split(';')
        .next()
        .and_then(|v| v.split_once('='))
        .is_some_and(|(tag, value)| tag.trim() == "v" && value.trim() == "DMARC1")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Policy {
    None,
    Quarantine,
    Reject,
}

fn policy(value: &str) -> Option<Policy> {
    match value.to_ascii_lowercase().as_str() {
        "none" => Some(Policy::None),
        "quarantine" => Some(Policy::Quarantine),
        "reject" => Some(Policy::Reject),
        _ => None,
    }
}

fn check_dmarc(domain: &str, silent: bool, look: &Lookups<'_>, report: &mut Report) {
    let name = format!("_dmarc.{domain}");
    let reject = |value: String| {
        silent.then(|| Publish {
            name: name.clone(),
            rtype: "TXT",
            value,
        })
    };
    let txts = match look.get(&name, Kind::Txt) {
        Answer::Failed(why) => {
            report.add(
                "dmarc.record",
                Status::Unknown,
                format!("lookup of {name} failed: {why}"),
                "DMARC could not be checked",
            );
            return;
        }
        Answer::NoData | Answer::NxDomain => Vec::new(),
        Answer::Records(txts) => txts,
    };
    let records: Vec<&String> = txts.iter().filter(|t| is_dmarc(t)).collect();
    let record = match records.as_slice() {
        [one] => *one,
        [] => {
            let observed = if txts.is_empty() {
                format!("no TXT record at {name}")
            } else {
                format!("no v=DMARC1 record at {name}, only: {}", txts.join(" | "))
            };
            report_dmarc_missing(domain, observed, reject(DMARC_REJECT.into()), report);
            return;
        }
        many => {
            report
                .add(
                    "dmarc.record",
                    Status::Fail,
                    txts.join(" | "),
                    format!(
                        "{} DMARC records: receivers ignore them all; keep one",
                        many.len()
                    ),
                )
                .publish = reject(DMARC_REJECT.into());
            return;
        }
    };

    let tags = Tags::parse(record);
    let requested = tags.get("p").and_then(policy);
    let problem = if let Some(tag) = tags.repeated() {
        Some(format!("tag `{tag}` appears twice"))
    } else if requested.is_none() {
        Some(match tags.get("p") {
            Some(value) => format!("p={value} is not none, quarantine or reject"),
            None => "the required tag p is missing".to_owned(),
        })
    } else {
        None
    };
    let (Some(requested), None) = (requested, &problem) else {
        report
            .add(
                "dmarc.record",
                Status::Fail,
                record,
                format!(
                    "receivers do not enforce it: {}",
                    problem.unwrap_or_default()
                ),
            )
            .publish = reject(DMARC_REJECT.into());
        return;
    };
    if tags.malformed.is_empty() {
        report.add(
            "dmarc.record",
            Status::Pass,
            record,
            "exactly one valid record",
        );
    } else {
        report.add(
            "dmarc.record",
            Status::Warn,
            record,
            format!(
                "these parts are not tag=value and are ignored: {}",
                tags.malformed.join(", ")
            ),
        );
    }
    report_dmarc_policy(&tags, requested, silent, report).publish =
        if requested == Policy::Reject && !testing(&tags) {
            None
        } else {
            reject(with_reject(&tags))
        };
    report_dmarc_tags(&tags, requested, report);
    report_dmarc_rua(domain, &tags, silent, report);
}

/// `t=y` (RFC 9989 section 4.7): receivers are asked not to apply the
/// policy yet.
fn testing(tags: &Tags) -> bool {
    tags.get("t").is_some_and(|v| v.eq_ignore_ascii_case("y"))
}

/// The same record with `p=reject` everywhere, keeping its other tags.
fn with_reject(tags: &Tags) -> String {
    let mut out = DMARC_REJECT.to_owned();
    for (tag, value) in &tags.tags {
        if !matches!(tag.as_str(), "v" | "p" | "sp" | "np" | "pct" | "t") {
            let _ = write!(out, "; {tag}={value}");
        }
    }
    out
}

fn report_dmarc_missing(
    domain: &str,
    observed: String,
    publish: Option<Publish>,
    report: &mut Report,
) {
    // An organizational domain is a public suffix plus one label, so a
    // two-label name has no parent to inherit from. Anything longer
    // needs the public suffix list to tell, and guessing would be wrong
    // for names like example.co.uk.
    if domain.split('.').count() > 2 {
        report.add(
            "dmarc.record",
            Status::Unknown,
            observed,
            "a policy may be inherited from the organizational domain, and the parent was not \
             checked: finding it needs the public suffix list; audit the parent domain itself",
        );
        return;
    }
    let finding = report.add(
        "dmarc.record",
        Status::Fail,
        observed,
        "receivers have no policy for mail that fails SPF and DKIM",
    );
    if publish.is_some() {
        finding.detail += "; the domain has no mail, so reject everything";
    } else {
        finding.detail +=
            "; start with p=none and a rua address you read, then move to quarantine and reject";
    }
    finding.publish = publish;
}

fn report_dmarc_policy<'r>(
    tags: &Tags,
    requested: Policy,
    silent: bool,
    report: &'r mut Report,
) -> &'r mut Finding {
    let (status, detail) = match requested {
        Policy::Reject if testing(tags) => (
            Status::Warn,
            "test mode (t=y): receivers are asked to send mail that fails to spam, not to reject it",
        ),
        Policy::Quarantine if testing(tags) => (
            Status::Warn,
            "test mode (t=y): receivers are asked to deliver mail that fails",
        ),
        Policy::None => (
            Status::Warn,
            "monitoring only: mail that fails is still delivered",
        ),
        Policy::Quarantine if silent => (
            Status::Warn,
            "mail that fails goes to spam; the domain has no mail, so reject it",
        ),
        Policy::Quarantine => (Status::Pass, "mail that fails goes to spam"),
        Policy::Reject => (Status::Pass, "mail that fails is rejected"),
    };
    let mut observed = format!("p={}", tags.get("p").unwrap_or_default());
    if testing(tags) {
        observed += "; t=y";
    }
    report.add("dmarc.policy", status, observed, detail)
}

fn report_dmarc_tags(tags: &Tags, requested: Policy, report: &mut Report) {
    if let Some(sp) = tags.get("sp") {
        let (status, detail) = match policy(sp) {
            None => (
                Status::Fail,
                "not none, quarantine or reject: receivers may ignore the whole policy",
            ),
            Some(sub) if sub < requested => (Status::Warn, "subdomains are less protected than p"),
            Some(_) => (Status::Pass, "subdomains are at least as protected as p"),
        };
        report.add("dmarc.subdomain_policy", status, format!("sp={sp}"), detail);
    } else {
        report.add(
            "dmarc.subdomain_policy",
            if requested == Policy::None {
                Status::Warn
            } else {
                Status::Pass
            },
            "no sp tag",
            "subdomains without a record of their own follow p",
        );
    }

    // RFC 9989 section 4.7: subdomains that do not exist follow np, then
    // sp, then p.
    if let Some(np) = tags.get("np") {
        let (status, detail) = match policy(np) {
            None => (
                Status::Fail,
                "not none, quarantine or reject: receivers may ignore the whole policy",
            ),
            Some(made_up) if made_up < requested => (
                Status::Warn,
                "mail from subdomains that do not exist is less protected than p",
            ),
            Some(_) => (
                Status::Pass,
                "subdomains that do not exist are at least as protected as p",
            ),
        };
        report.add(
            "dmarc.nonexistent_subdomain_policy",
            status,
            format!("np={np}"),
            detail,
        );
    }

    if let Some(pct) = tags.get("pct") {
        let parsed = pct
            .bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| pct.parse::<u8>().ok())
            .flatten()
            .filter(|n| *n <= 100);
        let (status, detail) = match parsed {
            Some(100) => (Status::Pass, "the policy covers all mail".to_owned()),
            Some(n) => (
                Status::Warn,
                format!(
                    "older receivers apply the policy to only {n}% of the mail that fails; RFC \
                     9989 removed this tag, so newer ones apply it to all"
                ),
            ),
            None => (Status::Warn, "not a number from 0 to 100".to_owned()),
        };
        report.add("dmarc.pct", status, format!("pct={pct}"), detail);
    } else {
        report.add(
            "dmarc.pct",
            Status::Pass,
            "no pct tag",
            "the policy covers all mail",
        );
    }
}

fn report_dmarc_rua(domain: &str, tags: &Tags, silent: bool, report: &mut Report) {
    let Some(rua) = tags.get("rua").filter(|v| !v.is_empty()) else {
        if silent {
            report.add(
                "dmarc.rua",
                Status::Pass,
                "no rua tag",
                "aggregate reports are optional for a domain without mail",
            );
        } else {
            report.add(
                "dmarc.rua",
                Status::Warn,
                "no rua tag",
                "nobody receives aggregate reports, so failures go unseen",
            );
        }
        return;
    };
    let mailboxes: Vec<&str> = rua
        .split(',')
        .filter_map(|uri| {
            let uri = uri.trim();
            let scheme = uri.get(..7)?;
            let address = uri.get(7..)?.split('!').next()?;
            let (user, host) = address.rsplit_once('@')?;
            (scheme.eq_ignore_ascii_case("mailto:")
                && !user.is_empty()
                && valid_name(&normalize(host)))
            .then_some(host)
        })
        .collect();
    let observed = format!("rua={rua}");
    if mailboxes.len() < rua.split(',').count() {
        report.add(
            "dmarc.rua",
            Status::Warn,
            observed,
            "not every destination is a valid mailto: address",
        );
        return;
    }
    let external = mailboxes.iter().any(|host| {
        let host = normalize(host);
        host != domain && !host.ends_with(&format!(".{domain}"))
    });
    report.add(
        "dmarc.rua",
        Status::Pass,
        observed,
        if external {
            "aggregate reports are requested; whether the other domain accepts them was not checked"
        } else {
            "aggregate reports are requested"
        },
    );
}

// ── DKIM ────────────────────────────────────────────────────────────

/// Decode base64 with optional padding, ignoring folding whitespace.
fn base64(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut bits, mut have) = (0u32, 0u32);
    let clean: String = text.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let body = clean.trim_end_matches('=');
    if clean.len() - body.len() > 2 || body.len() % 4 == 1 {
        return None;
    }
    for c in body.bytes() {
        let value = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        bits = (bits << 6) | u32::from(value);
        have += 6;
        if have >= 8 {
            have -= 8;
            out.push(u8::try_from((bits >> have) & 0xff).ok()?);
        }
    }
    Some(out)
}

/// Read one DER element with `tag`: (content, rest).
fn der(data: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (&[found, first], rest) = data.split_first_chunk::<2>()?;
    if found != tag {
        return None;
    }
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7f);
        if !(1..=3).contains(&count) {
            return None;
        }
        let (digits, rest) = rest.split_at_checked(count)?;
        let len = digits.iter().fold(0, |n, b| (n << 8) | usize::from(*b));
        (len, rest)
    };
    rest.split_at_checked(len)
}

/// Modulus length of an RSA public key: `SubjectPublicKeyInfo`, or the
/// bare `RSAPublicKey` that RFC 6376 also describes.
fn rsa_bits(key: &[u8]) -> Option<usize> {
    const RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
    let (outer, _) = der(key, 0x30)?;
    let numbers = if let Some((algorithm, rest)) = der(outer, 0x30) {
        if der(algorithm, 0x06)?.0 != RSA_ENCRYPTION {
            return None;
        }
        let (bit_string, _) = der(rest, 0x03)?;
        der(bit_string.strip_prefix(&[0])?, 0x30)?.0
    } else {
        outer
    };
    let (modulus, rest) = der(numbers, 0x02)?;
    der(rest, 0x02)?; // the exponent
    let first = modulus.iter().position(|b| *b != 0)?;
    let significant = &modulus[first..];
    Some(significant.len() * 8 - significant[0].leading_zeros() as usize)
}

/// What the TXT records at one selector say.
enum Key {
    /// Nothing there that reads as a DKIM key.
    Absent(String),
    Revoked,
    Found(Status, String),
}

fn judge_key(txts: &[String]) -> Key {
    // `v` is optional, but when present it must be DKIM1; `p` is
    // required. A wildcard TXT for something else has neither.
    let keys: Vec<Tags> = txts
        .iter()
        .map(|t| Tags::parse(t))
        .filter(|t| t.get("p").is_some() && t.get("v").is_none_or(|v| v == "DKIM1"))
        .collect();
    let tags = match keys.as_slice() {
        [] => return Key::Absent(format!("TXT without a DKIM key: {}", txts.join(" | "))),
        [one] => one,
        many => {
            return Key::Found(
                Status::Fail,
                format!(
                    "{} keys at one selector: verifiers may pick any",
                    many.len()
                ),
            );
        }
    };
    if let Some(tag) = tags.repeated() {
        return Key::Found(Status::Fail, format!("tag `{tag}` appears twice"));
    }
    if let Some(piece) = tags.malformed.first() {
        return Key::Found(Status::Fail, format!("`{piece}` is not tag=value"));
    }
    let p = tags.get("p").unwrap_or_default();
    if p.is_empty() {
        return Key::Revoked;
    }
    let (status, text) = match (tags.get("k").unwrap_or("rsa"), base64(p)) {
        (_, None) => (Status::Fail, "the key is not valid base64".to_owned()),
        ("rsa", Some(key)) => match rsa_bits(&key) {
            None => (Status::Fail, "the RSA key is malformed".to_owned()),
            Some(bits) if bits < 1024 => (
                Status::Fail,
                format!("RSA {bits} bits: too weak, verifiers ignore it"),
            ),
            Some(bits) if bits < 2048 => (
                Status::Warn,
                format!("RSA {bits} bits: move to 2048 or more"),
            ),
            Some(bits) => (Status::Pass, format!("RSA {bits} bits")),
        },
        ("ed25519", Some(key)) if key.len() == 32 => (Status::Pass, "Ed25519".to_owned()),
        ("ed25519", Some(_)) => (Status::Fail, "the Ed25519 key is malformed".to_owned()),
        (other, Some(_)) => (
            Status::Warn,
            format!("key type `{other}` is not one verifiers know"),
        ),
    };
    let testing = tags
        .get("t")
        .is_some_and(|t| t.split(':').any(|flag| flag.trim() == "y"));
    if testing && status == Status::Pass {
        return Key::Found(
            Status::Warn,
            format!("{text}, in test mode (t=y): verifiers treat its mail as unsigned"),
        );
    }
    Key::Found(status, text)
}

fn check_dkim(
    domain: &str,
    given: &[String],
    silent: bool,
    look: &Lookups<'_>,
    report: &mut Report,
) {
    let mut tried: Vec<(&str, bool)> = Vec::new();
    for (selector, is_given) in given
        .iter()
        .map(|s| (s.as_str(), true))
        .chain(WELL_KNOWN_SELECTORS.iter().map(|s| (*s, false)))
    {
        if !tried.iter().any(|(s, _)| *s == selector) {
            tried.push((selector, is_given));
        }
    }
    let mut found = false;
    let mut failed = Vec::new();
    let mut revoked = Vec::new();
    for (selector, is_given) in &tried {
        let name = format!("{selector}._domainkey.{domain}");
        let check = format!("dkim.{selector}");
        let key = match look.get(&name, Kind::Txt) {
            Answer::Failed(why) if *is_given => {
                report.add(
                    &check,
                    Status::Unknown,
                    format!("lookup of {name} failed: {why}"),
                    "this selector could not be checked",
                );
                continue;
            }
            Answer::Failed(why) => {
                failed.push(format!("{selector} ({why})"));
                continue;
            }
            Answer::NoData | Answer::NxDomain => Key::Absent(format!("no TXT record at {name}")),
            Answer::Records(txts) => judge_key(&txts),
        };
        match key {
            Key::Absent(observed) if *is_given => {
                report.add(
                    &check,
                    Status::Fail,
                    observed,
                    "mail signed with this selector cannot be verified",
                );
            }
            Key::Absent(_) => {}
            Key::Revoked if *is_given => {
                found = true;
                report.add(
                    &check,
                    Status::Fail,
                    "revoked key (empty p=)",
                    "mail signed with this selector fails DKIM",
                );
            }
            Key::Revoked => revoked.push(*selector),
            Key::Found(status, text) => {
                found = true;
                report.add(&check, status, text, format!("key at {name}"));
            }
        }
    }
    if !revoked.is_empty() {
        report.add(
            "dkim.revoked",
            if silent { Status::Pass } else { Status::Warn },
            format!("revoked key (empty p=) at: {}", revoked.join(", ")),
            "expected after a key rotation; mail signed with these selectors fails DKIM",
        );
    }
    if !failed.is_empty() {
        report.add(
            "dkim.unchecked",
            Status::Unknown,
            format!("lookup failed for: {}", failed.join("; ")),
            "these common selectors could not be checked",
        );
    }
    let names: Vec<&str> = tried.iter().map(|(s, _)| *s).collect();
    if !found && silent {
        report.add(
            "dkim.search",
            Status::Pass,
            format!("no active key at the selectors tried: {}", names.join(", ")),
            "a domain that sends no mail needs none",
        );
    } else if !found {
        report.add(
            "dkim.search",
            Status::Unknown,
            format!("no active key at the selectors tried: {}", names.join(", ")),
            "this does not mean the domain has no DKIM: DNS cannot list selectors; pass the \
             `s=` value of a DKIM-Signature header with --selector",
        );
    }
    report.dkim_selectors_tried = names.into_iter().map(str::to_owned).collect();
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::Edns;
    use hickory_proto::rr::Record;
    use hickory_proto::rr::rdata::SOA;

    const D: &str = "example.com";
    // Throwaway public keys from `openssl genrsa`.
    const RSA_512: &str = "MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBALkkbAUJLv/atpC0vHjsY0SbTNx1Gp5dBtDtwn25wZp+VbKn2j3ND7v/UI053zg6+pKk6LUwbD8n0+JYZnOhQO0CAwEAAQ==";
    const RSA_1024: &str = "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCdT7i4yUDyMB8RhyZWH8TpasPFcvafjzorf7ZftgdbXvm72JRorth0LZzYqiPKTzHVdTj3cyiznppyM9hEkzQ8eQE2xrl+6PQ9NA9Ta/39UOFjHT1gf82Qtd9DdsGsnXruaRKKzn+S11yOp2kNXIPEfgsXlw7kOVP0TEfMDgUXywIDAQAB";
    const RSA_2048: &str = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA2uLv/uo/SCWkztWOFks5WjoMF+0tJM8dVuFx1VcA56ulNvCzt7NfgFVIB95oEKeQfr8LZZDEv49YdoJPlUPbhPdcmDMDQwLo1ZXis0LPHV4eaLU6n9LdOFG1s1TJr2RrismbV/klxgqFUADWqrvjMOEYZ8llRPYdsvBXj1p9FEQ9LBJTNkcTILn/eTL4R3Ritlemf/OVLHE7342zp2flC3NBu47x23C1yLtkdGo/BSuCEmdG1sSIKF1+Btaa7Myl3t2tqrcPPmFNISKR1wYkrDYiJVuj0SCC74oTEIriClXoITYKBKYqfxyfT5AMJ3cxEzgFhAlTsUAZgJbuAl7eSwIDAQAB";
    const RSA_2048_PKCS1: &str = "MIIBCgKCAQEAwlfAFJZB6qrKRUaT7HANB8u5vw0PmK3gBY6PbmOpiy0aO6OI20ybh/e54T+Us2/vl2mf4/cXakWrYd3qf0kIqWp2P/V6DwByik0YLNzKfjhBCt5thlNpAfak2SxJ5wrGr7lR2NMPSRZLJBIEWhTUc61DoTAVe1GnEX9LZc76bjxFt6p0zWvc9kP0MmR5EVUM62qDfsHJt3y6W1MMXWlm1iN1/CrlSDH5rdvUXl4OSMqfJ570Tzp/UNEf5DELPWiUzFj2PD2A6fPxqTUNpq3QJ80W8Snf5JxTBHHuwV+e2tv7Tz9WmkE6w2WzzPbocZjQFLz3XI1V8/k+YWs0J7QQdQIDAQAB";
    const GOOD_DMARC: &str = "v=DMARC1; p=reject; rua=mailto:dmarc@example.com";

    /// A zone; names not in it do not exist.
    #[derive(Clone)]
    struct Zone(Answers);

    impl Zone {
        fn set(mut self, name: &str, kind: Kind, answer: Answer) -> Self {
            self.0.insert(
                Question {
                    name: name.into(),
                    kind,
                },
                answer,
            );
            self
        }

        fn txt(self, name: &str, texts: &[&str]) -> Self {
            self.set(name, Kind::Txt, records(texts))
        }

        /// A domain with mail, sound DMARC and this SPF record.
        fn mail(spf: &str) -> Self {
            Self(Answers::new())
                .set(D, Kind::Mx, records(&["mx.example.com"]))
                .txt(D, &["unrelated=1", spf])
                .txt("_dmarc.example.com", &[GOOD_DMARC])
        }

        /// A domain that exists and publishes nothing.
        fn bare() -> Self {
            Self(Answers::new())
                .set(D, Kind::Mx, Answer::NoData)
                .set(D, Kind::Txt, Answer::NoData)
        }

        fn audit(&self, selectors: &[&str]) -> Report {
            self.audit_domain(D, selectors)
        }

        fn audit_domain(&self, domain: &str, selectors: &[&str]) -> Report {
            let selectors: Vec<String> = selectors.iter().map(|s| (*s).to_owned()).collect();
            let mut answers = Answers::new();
            for _ in 0..100 {
                match evaluate(domain, &selectors, &answers) {
                    Step::Done(report) => return report,
                    Step::Need(questions) => {
                        assert_ne!(questions, []);
                        for q in questions {
                            let answer = self.0.get(&q).cloned().unwrap_or(Answer::NxDomain);
                            assert!(answers.insert(q, answer).is_none(), "asked twice");
                        }
                    }
                }
            }
            panic!("the evaluation does not end");
        }
    }

    fn records(values: &[&str]) -> Answer {
        Answer::Records(values.iter().map(|v| (*v).to_owned()).collect())
    }

    fn timeout() -> Answer {
        Answer::Failed("timed out".into())
    }

    #[track_caller]
    fn finding<'r>(report: &'r Report, check: &str) -> &'r Finding {
        report
            .findings
            .iter()
            .find(|f| f.check == check)
            .unwrap_or_else(|| panic!("no {check} in {:#?}", report.findings))
    }

    #[track_caller]
    fn expect(report: &Report, check: &str, status: Status) {
        let f = finding(report, check);
        assert_eq!(f.status, status, "{f:#?}");
    }

    fn published(report: &Report, check: &str) -> Option<String> {
        let publish = finding(report, check).publish.as_ref()?;
        Some(format!("{} {}", publish.name, publish.value))
    }

    // ── SPF ──

    #[test]
    fn a_sound_domain_passes_everything() {
        let report = Zone::mail("v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 mx -all")
            .txt(
                "s1._domainkey.example.com",
                &[&format!("v=DKIM1; p={RSA_2048}")],
            )
            .audit(&[]);
        assert_eq!(
            report.count(Status::Pass),
            report.findings.len(),
            "{report:#?}"
        );
        assert_eq!(finding(&report, "spf.lookups").observed, "1 DNS lookups");
    }

    #[test]
    fn spf_must_be_exactly_one_record() {
        let none = Zone::mail("v=spf10 -all").audit(&[]);
        expect(&none, "spf.record", Status::Fail);
        assert_eq!(published(&none, "spf.record"), None, "senders are unknown");

        let two = Zone::mail("")
            .txt(D, &["v=spf1 -all", "V=SPF1 mx -all"])
            .audit(&[]);
        expect(&two, "spf.record", Status::Fail);
        assert!(finding(&two, "spf.record").detail.contains("permerror"));
    }

    #[test]
    fn spf_terminal_qualifier() {
        for (end, status) in [
            ("-all", Status::Pass),
            ("~all", Status::Pass),
            ("?all", Status::Fail),
            ("+all", Status::Fail),
            ("ALL", Status::Fail),
            ("", Status::Fail),
        ] {
            let report = Zone::mail(&format!("v=spf1 ip4:192.0.2.1 {end}")).audit(&[]);
            expect(&report, "spf.all", status);
            expect(&report, "spf.record", Status::Pass);
        }
    }

    #[test]
    fn spf_redirect_supplies_the_terminal_unless_all_is_present() {
        let zone = Zone::mail("v=spf1 redirect=_spf.example.net")
            .txt("_spf.example.net", &["v=spf1 ip4:192.0.2.1 ~all"]);
        let report = zone.audit(&[]);
        expect(&report, "spf.all", Status::Pass);
        assert_eq!(finding(&report, "spf.lookups").observed, "1 DNS lookups");

        let open = zone
            .clone()
            .txt("_spf.example.net", &["v=spf1 +all"])
            .audit(&[]);
        expect(&open, "spf.all", Status::Fail);

        let broken = zone.clone().txt("_spf.example.net", &["x"]).audit(&[]);
        expect(&broken, "spf.all", Status::Fail);
        expect(&broken, "spf.record", Status::Fail);

        let ignored = Zone::mail("v=spf1 redirect=gone.example.net -all").audit(&[]);
        expect(&ignored, "spf.record", Status::Pass);
        assert_eq!(finding(&ignored, "spf.lookups").observed, "0 DNS lookups");
    }

    #[test]
    fn spf_that_lets_everyone_in_through_the_side_is_caught() {
        let include = Zone::mail("v=spf1 include:open.example.net -all")
            .txt("open.example.net", &["v=spf1 all"]);
        expect(&include.audit(&[]), "spf.all", Status::Fail);
        // Only a pass inside a passing include is a pass outside.
        for (outer, inner) in [("~include", "+all"), ("include", "~all")] {
            let report = Zone::mail(&format!("v=spf1 {outer}:x.example.net -all"))
                .txt("x.example.net", &[&format!("v=spf1 {inner}")])
                .audit(&[]);
            expect(&report, "spf.all", Status::Pass);
        }
        let whole = Zone::mail("v=spf1 ip4:0.0.0.0/0 -all").audit(&[]);
        expect(&whole, "spf.all", Status::Fail);
    }

    #[test]
    fn spf_counts_lookups_recursively() {
        // include (1) + its four terms, and five more at the top: 10.
        let terms = "exists:e.example.net a:a.example.net mx:m.example.net ptr";
        let zone = |top: &str| {
            Zone::mail(&format!("v=spf1 include:i.example.net {top} -all"))
                .txt(
                    "i.example.net",
                    &[&format!("v=spf1 {terms} ip4:192.0.2.1 ?all")],
                )
                .set("e.example.net", Kind::A, records(&["127.0.0.2"]))
                .set("a.example.net", Kind::Aaaa, records(&["2001:db8::1"]))
                .set("m.example.net", Kind::Mx, records(&["mx.example.net"]))
        };
        let ten = zone("mx mx mx mx mx").audit(&[]);
        assert_eq!(finding(&ten, "spf.lookups").observed, "10 DNS lookups");
        expect(&ten, "spf.lookups", Status::Pass);
        expect(&ten, "spf.record", Status::Warn); // ptr
        expect(&ten, "spf.void_lookups", Status::Pass);

        let eleven = zone("mx mx mx mx mx mx").audit(&[]);
        assert_eq!(finding(&eleven, "spf.lookups").observed, "11 DNS lookups");
        expect(&eleven, "spf.lookups", Status::Fail);

        let after_all = Zone::mail("v=spf1 -all mx mx mx mx mx mx mx mx mx mx mx").audit(&[]);
        expect(&after_all, "spf.lookups", Status::Pass);
    }

    #[test]
    fn spf_void_lookups() {
        for (n, status) in [(0, Status::Pass), (2, Status::Warn), (3, Status::Fail)] {
            let mut spf = "v=spf1".to_owned();
            for i in 0..n {
                let _ = write!(spf, " a:gone{i}.example.net");
            }
            let report = Zone::mail(&format!("{spf} -all")).audit(&[]);
            expect(&report, "spf.void_lookups", status);
        }
    }

    #[test]
    fn spf_void_lookups_of_a_sender_on_the_other_family() {
        let audit = |hosts: usize, v6: &Answer| {
            let mut spf = "v=spf1".to_owned();
            for i in 0..hosts {
                let _ = write!(spf, " a:h{i}.example.net");
            }
            let mut zone = Zone::mail(&format!("{spf} -all"));
            for i in 0..hosts {
                let host = format!("h{i}.example.net");
                zone = zone.set(&host, Kind::A, records(&["192.0.2.1"])).set(
                    &host,
                    Kind::Aaaa,
                    v6.clone(),
                );
            }
            zone.audit(&[])
        };
        expect(&audit(2, &Answer::NoData), "spf.void_lookups", Status::Pass);
        expect(&audit(3, &Answer::NoData), "spf.void_lookups", Status::Warn);
        expect(&audit(1, &timeout()), "spf.void_lookups", Status::Unknown);
        let both = audit(3, &records(&["2001:db8::1"]));
        expect(&both, "spf.void_lookups", Status::Pass);
    }

    #[test]
    fn spf_exists_with_a_fixed_name_lets_everyone_in() {
        let audit = |spf: &str| {
            Zone::mail(spf)
                .set("on.example.net", Kind::A, records(&["127.0.0.2"]))
                .audit(&[])
        };
        let open = audit("v=spf1 exists:on.example.net -all");
        expect(&open, "spf.all", Status::Fail);
        let failed = Zone::mail("v=spf1 exists:on.example.net -all")
            .set("on.example.net", Kind::A, timeout())
            .audit(&[]);
        expect(&failed, "spf.all", Status::Unknown);
        for bad in [" ?all", ""] {
            let known = Zone::mail(&format!("v=spf1 exists:on.example.net{bad}"))
                .set("on.example.net", Kind::A, timeout())
                .audit(&[]);
            expect(&known, "spf.all", Status::Fail);
        }
        let denied = audit("v=spf1 -exists:on.example.net -all");
        expect(&denied, "spf.all", Status::Pass);
        let per_sender = audit("v=spf1 exists:%{i}.example.net -all");
        expect(&per_sender, "spf.all", Status::Pass);
    }

    #[test]
    fn spf_malformed_macros_are_a_permerror() {
        for spec in [
            "%{i}.example.net",
            "%{ir}.%{v}._spf.%{d2}",
            "%{l1r-}.example.net",
            "a%%b%_c%-d.example.net",
            "100%%{i}.example.net",
            "%{D}.example.net",
        ] {
            assert!(valid_macros(spec), "{spec}");
        }
        for spec in [
            "%{i.example.net",
            "%i.example.net",
            "%{x}.example.net",
            "%{d0}.a",
            "a%",
            "%{}.a",
        ] {
            assert!(!valid_macros(spec), "{spec}");
        }
        let report = Zone::mail("v=spf1 exists:%{i.spf.example.net -all").audit(&[]);
        expect(&report, "spf.record", Status::Fail);
    }

    #[test]
    fn spf_void_lookups_say_mx_hosts_were_not_checked() {
        let report = Zone::mail("v=spf1 mx -all").audit(&[]);
        let voids = finding(&report, "spf.void_lookups");
        assert!(voids.detail.contains("not checked"), "{voids:#?}");
    }

    #[test]
    fn spf_include_loops_end_and_fail() {
        let itself = Zone::mail("v=spf1 include:example.com -all").audit(&[]);
        assert!(
            finding(&itself, "spf.record").detail.contains("loops"),
            "{itself:#?}"
        );
        let pair = Zone::mail("v=spf1 include:b.example.net -all")
            .txt("b.example.net", &["v=spf1 redirect=Example.com."])
            .audit(&[]);
        expect(&pair, "spf.record", Status::Fail);
    }

    #[test]
    fn a_hostile_record_stops_being_followed() {
        let fan = "include:a.example.net ".repeat(9);
        let mut zone = Zone::mail(&format!("v=spf1 {fan} -all"));
        for (from, to) in [("a", "b"), ("b", "c"), ("c", "d")] {
            let sub = fan.replace("a.example", &format!("{to}.example"));
            zone = zone.txt(&format!("{from}.example.net"), &[&format!("v=spf1 {sub}")]);
        }
        let report = zone.txt("d.example.net", &["v=spf1"]).audit(&[]);
        let f = finding(&report, "spf.lookups");
        assert_eq!(
            (f.status, f.observed.as_str()),
            (Status::Fail, "more than 50 DNS lookups")
        );
    }

    #[test]
    fn spf_broken_includes_and_syntax_are_permerrors() {
        let gone = Zone::mail("v=spf1 include:gone.example.net -all").audit(&[]);
        expect(&gone, "spf.record", Status::Fail);
        for bad in [
            "ipv4:192.0.2.1",
            "ip4:192.0.2.300",
            "ip4:192.0.2.0/33",
            "ip6:192.0.2.1",
            "include:",
            "include",
            "a:",
            "a:bad/name",
            "mx/64",
            "-all:x",
            "all,",
            "redirect=a.example.net redirect=b.example.net",
            "caf\u{e9}",
        ] {
            let report = Zone::mail(&format!("v=spf1 {bad} -all")).audit(&[]);
            expect(&report, "spf.record", Status::Fail);
        }
        for good in [
            "a/24",
            "a//64",
            "mx/24//64",
            "a:h.example.net/24",
            "x-y=z",
            "exp=e.example.net",
        ] {
            assert!(
                parse_spf(&format!("v=spf1  {good} -all ")).is_ok(),
                "{good}"
            );
        }
    }

    #[test]
    fn spf_mx_term_with_too_many_hosts() {
        let hosts: Vec<String> = (0..11).map(|i| format!("mx{i}.example.net")).collect();
        let report = Zone::mail("v=spf1 mx:big.example.net -all")
            .set("big.example.net", Kind::Mx, Answer::Records(hosts))
            .audit(&[]);
        expect(&report, "spf.record", Status::Fail);
    }

    #[test]
    fn spf_macros_are_expanded_or_declared_unverified() {
        let own = Zone::mail("v=spf1 include:%{d}.spf.example.net -all")
            .txt("example.com.spf.example.net", &["v=spf1 -all"])
            .audit(&[]);
        expect(&own, "spf.record", Status::Pass);
        let sender = Zone::mail("v=spf1 include:%{i}.spf.example.net -all").audit(&[]);
        expect(&sender, "spf.record", Status::Unknown);
        expect(&sender, "spf.lookups", Status::Unknown);
        let exists = Zone::mail("v=spf1 exists:%{i}.spf.example.net -all").audit(&[]);
        expect(&exists, "spf.lookups", Status::Pass);
        expect(&exists, "spf.void_lookups", Status::Pass); // one at most
        let three = "exists:%{i}.spf.example.net ".repeat(3);
        let many = Zone::mail(&format!("v=spf1 {three} -all")).audit(&[]);
        expect(&many, "spf.void_lookups", Status::Unknown);
    }

    // ── Failed lookups are never "missing" ──

    #[test]
    fn failed_lookups_are_unknown() {
        let report = Zone(Answers::new())
            .set(D, Kind::Mx, timeout())
            .set(D, Kind::Txt, timeout())
            .set("_dmarc.example.com", Kind::Txt, timeout())
            .set("mine._domainkey.example.com", Kind::Txt, timeout())
            .set("s1._domainkey.example.com", Kind::Txt, timeout())
            .audit(&["mine"]);
        assert_eq!(
            report.count(Status::Unknown),
            report.findings.len(),
            "{report:#?}"
        );
        assert!(report.findings.iter().all(|f| f.publish.is_none()));
        expect(&report, "dkim.unchecked", Status::Unknown);
    }

    #[test]
    fn a_failed_include_is_unknown_unless_the_limit_is_already_passed() {
        let few = Zone::mail("v=spf1 include:slow.example.net a:slow.example.net -all")
            .set("slow.example.net", Kind::Txt, timeout())
            .set("slow.example.net", Kind::A, timeout())
            .audit(&[]);
        expect(&few, "spf.record", Status::Unknown);
        expect(&few, "spf.lookups", Status::Unknown);
        expect(&few, "spf.void_lookups", Status::Unknown);
        expect(&few, "spf.all", Status::Pass);

        let many = Zone::mail(&format!(
            "v=spf1 include:slow.example.net {} -all",
            "mx ".repeat(10)
        ))
        .set("slow.example.net", Kind::Txt, timeout())
        .audit(&[]);
        expect(&many, "spf.lookups", Status::Fail);

        let redirect = Zone::mail("v=spf1 redirect=slow.example.net")
            .set("slow.example.net", Kind::Txt, timeout())
            .audit(&[]);
        expect(&redirect, "spf.all", Status::Unknown);
    }

    #[test]
    fn a_name_that_does_not_exist_gets_no_advice() {
        let report = Zone(Answers::new()).audit(&[]);
        assert_eq!(report.findings.len(), 1);
        expect(&report, "domain", Status::Unknown);
    }

    // ── DMARC ──

    fn dmarc(record: &str) -> Report {
        Zone::mail("v=spf1 mx -all")
            .txt("_dmarc.example.com", &[record])
            .audit(&[])
    }

    #[test]
    fn dmarc_must_be_exactly_one_record() {
        for bad in [
            "v=dmarc1; p=reject",
            "p=reject; v=DMARC1",
            "v=DMARC1 p=reject",
            "junk",
        ] {
            let report = dmarc(bad);
            expect(&report, "dmarc.record", Status::Fail);
            assert!(finding(&report, "dmarc.record").observed.contains(bad));
        }
        let two = Zone::mail("v=spf1 -all")
            .txt("_dmarc.example.com", &[GOOD_DMARC, "v=DMARC1; p=none"])
            .audit(&[]);
        expect(&two, "dmarc.record", Status::Fail);
        // Another TXT next to it is discarded, not an error.
        let noise = Zone::mail("v=spf1 -all")
            .txt("_dmarc.example.com", &["junk", GOOD_DMARC])
            .audit(&[]);
        expect(&noise, "dmarc.record", Status::Pass);
    }

    #[test]
    fn dmarc_policy_tags() {
        for (record, check, status) in [
            ("v=DMARC1;p=REJECT;", "dmarc.policy", Status::Pass),
            ("v=DMARC1; p=quarantine", "dmarc.policy", Status::Pass),
            ("v=DMARC1; p=none", "dmarc.policy", Status::Warn),
            (
                "v=DMARC1; rua=mailto:a@b.example",
                "dmarc.record",
                Status::Fail,
            ),
            ("v=DMARC1; p=block", "dmarc.record", Status::Fail),
            ("v=DMARC1; p=none; p=reject", "dmarc.record", Status::Fail),
            ("v=DMARC1; p=reject; oops", "dmarc.record", Status::Warn),
            (
                "v=DMARC1; p=reject; sp=none",
                "dmarc.subdomain_policy",
                Status::Warn,
            ),
            (
                "v=DMARC1; p=none; sp=reject",
                "dmarc.subdomain_policy",
                Status::Pass,
            ),
            (
                "v=DMARC1; p=reject; sp=all",
                "dmarc.subdomain_policy",
                Status::Fail,
            ),
            ("v=DMARC1; p=reject", "dmarc.subdomain_policy", Status::Pass),
            ("v=DMARC1; p=reject; pct=100", "dmarc.pct", Status::Pass),
            ("v=DMARC1; p=reject; pct=20", "dmarc.pct", Status::Warn),
            ("v=DMARC1; p=reject; pct=101", "dmarc.pct", Status::Warn),
            ("v=DMARC1; p=reject; pct=", "dmarc.pct", Status::Warn),
            (
                "v=DMARC1; p=reject; np=none",
                "dmarc.nonexistent_subdomain_policy",
                Status::Warn,
            ),
            (
                "v=DMARC1; p=quarantine; np=reject",
                "dmarc.nonexistent_subdomain_policy",
                Status::Pass,
            ),
            (
                "v=DMARC1; p=reject; np=all",
                "dmarc.nonexistent_subdomain_policy",
                Status::Fail,
            ),
            ("v=DMARC1; p=reject; t=y", "dmarc.policy", Status::Warn),
            ("v=DMARC1; p=quarantine; t=Y", "dmarc.policy", Status::Warn),
            ("v=DMARC1; p=reject; t=n", "dmarc.policy", Status::Pass),
            ("v=DMARC1; p=reject", "dmarc.rua", Status::Warn),
            (
                "v=DMARC1; p=reject; rua=a@b.example",
                "dmarc.rua",
                Status::Warn,
            ),
            (
                "v=DMARC1; p=reject; rua=mailto:a@b.example!10m",
                "dmarc.rua",
                Status::Pass,
            ),
        ] {
            expect(&dmarc(record), check, status);
        }
        assert!(
            finding(
                &dmarc("v=DMARC1; p=none; rua=mailto:a@b.example"),
                "dmarc.rua"
            )
            .detail
            .contains("not checked")
        );
    }

    #[test]
    fn dmarc_missing_on_a_subdomain_does_not_guess_the_parent() {
        let zone = Zone::bare()
            .set("a.example.com", Kind::Mx, records(&["mx.example.com"]))
            .txt("a.example.com", &["v=spf1 -all"]);
        let sub = zone.audit_domain("a.example.com", &[]);
        expect(&sub, "dmarc.record", Status::Unknown);
        assert!(
            finding(&sub, "dmarc.record")
                .detail
                .contains("parent was not checked")
        );
        expect(&zone.audit(&[]), "dmarc.record", Status::Fail);
    }

    // ── Domains without mail ──

    #[test]
    fn a_domain_that_declares_no_mail_is_told_what_to_publish_and_then_passes() {
        let zone = Zone::bare().set(D, Kind::Mx, records(&[""]));
        let before = zone.audit(&[]);
        assert_eq!(
            published(&before, "spf.record").as_deref(),
            Some("example.com v=spf1 -all")
        );
        assert_eq!(
            published(&before, "dmarc.record").as_deref(),
            Some("_dmarc.example.com v=DMARC1; p=reject")
        );
        let mut fixed = zone;
        for publish in before.findings.iter().filter_map(|f| f.publish.as_ref()) {
            fixed = fixed.txt(&publish.name, &[&publish.value]);
        }
        let after = fixed.audit(&[]);
        assert_eq!(
            after.count(Status::Pass),
            after.findings.len(),
            "{after:#?}"
        );
    }

    #[test]
    fn a_domain_without_mail_in_dmarc_test_mode_is_told_to_leave_it() {
        let report = Zone::bare()
            .set(D, Kind::Mx, records(&[""]))
            .txt(D, &["v=spf1 -all"])
            .txt("_dmarc.example.com", &["v=DMARC1; p=reject; np=none; t=y"])
            .audit(&[]);
        assert_eq!(
            published(&report, "dmarc.policy").as_deref(),
            Some("_dmarc.example.com v=DMARC1; p=reject")
        );
    }

    /// An app that sends through a provider has a DKIM key and no MX.
    /// Told to publish `p=reject` and `-all`, it could lose its mail.
    #[test]
    fn no_mx_is_not_taken_as_no_mail() {
        let zone = Zone::bare().set(D, Kind::Mx, Answer::NoData);
        let report = zone.audit(&[]);
        for check in ["spf.record", "dmarc.record"] {
            expect(&report, check, Status::Fail);
            assert_eq!(published(&report, check), None, "{check}");
        }
        expect(&report, "dkim.search", Status::Unknown);

        // `-all` with no senders is the domain's own word.
        let report = zone.txt(D, &["v=spf1 -all"]).audit(&[]);
        assert_eq!(
            published(&report, "dmarc.record").as_deref(),
            Some("_dmarc.example.com v=DMARC1; p=reject")
        );
    }

    #[test]
    fn a_domain_without_mail_and_a_soft_policy() {
        let report = Zone::bare()
            .set(D, Kind::Mx, records(&[""]))
            .txt(D, &["v=spf1 ~all"])
            .txt(
                "_dmarc.example.com",
                &["v=DMARC1; p=none; pct=5; rua=mailto:a@example.com"],
            )
            .audit(&[]);
        expect(&report, "spf.all", Status::Warn);
        assert_eq!(
            published(&report, "spf.all").as_deref(),
            Some("example.com v=spf1 -all")
        );
        assert_eq!(
            published(&report, "dmarc.policy").as_deref(),
            Some("_dmarc.example.com v=DMARC1; p=reject; rua=mailto:a@example.com")
        );
    }

    #[test]
    fn a_domain_without_mx_that_names_senders_is_not_told_to_block_them() {
        let report = Zone::bare()
            .txt(D, &["v=spf1 ip4:192.0.2.1 -all"])
            .audit(&[]);
        expect(&report, "spf.all", Status::Pass);
        assert!(
            report.findings.iter().all(|f| f.publish.is_none()),
            "{report:#?}"
        );
    }

    #[test]
    fn null_mx_next_to_a_real_one_is_an_error() {
        let report = Zone::mail("v=spf1 -all")
            .set(D, Kind::Mx, records(&["", "mx.example.com"]))
            .audit(&[]);
        expect(&report, "mx", Status::Fail);
    }

    // ── DKIM ──

    fn dkim(record: &str) -> Finding {
        let report = Zone::mail("v=spf1 -all")
            .txt("mine._domainkey.example.com", &[record])
            .audit(&["mine"]);
        finding(&report, "dkim.mine").clone()
    }

    #[test]
    fn dkim_keys() {
        let ed = "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";
        for (record, status, text) in [
            (
                format!("v=DKIM1; k=rsa; p={RSA_2048}"),
                Status::Pass,
                "RSA 2048 bits",
            ),
            (format!("p={RSA_2048_PKCS1}"), Status::Pass, "RSA 2048 bits"),
            (
                format!("v=DKIM1; p={RSA_1024}"),
                Status::Warn,
                "RSA 1024 bits",
            ),
            (
                format!("v=DKIM1; p={RSA_512}"),
                Status::Fail,
                "RSA 512 bits",
            ),
            (
                format!("v=DKIM1; k=ed25519; p={ed}"),
                Status::Pass,
                "Ed25519",
            ),
            (
                format!("v=DKIM1; k=ed25519; p={RSA_1024}"),
                Status::Fail,
                "malformed",
            ),
            (format!("v=DKIM1; p={ed}"), Status::Fail, "malformed"),
            (format!("v=DKIM1; k=new; p={ed}"), Status::Warn, "`new`"),
            (
                format!("v=DKIM1; p={}", &RSA_2048[..80]),
                Status::Fail,
                "malformed",
            ),
            ("v=DKIM1; p=***".into(), Status::Fail, "base64"),
            (
                format!("v=DKIM1; t=s:y; p={RSA_2048}"),
                Status::Warn,
                "test mode",
            ),
            ("v=DKIM1; p=".into(), Status::Fail, "revoked"),
            ("v=spf1 -all".into(), Status::Fail, "without a DKIM key"),
        ] {
            let f = dkim(&record);
            assert_eq!(f.status, status, "{f:#?}");
            assert!(f.observed.contains(text), "{f:#?}");
        }
        let folded = format!("v=DKIM1; p={} {}", &RSA_2048[..99], &RSA_2048[99..]);
        assert_eq!(dkim(&folded).status, Status::Pass);
    }

    #[test]
    fn dkim_none_found_is_unknown_and_says_what_was_tried() {
        let report = Zone::mail("v=spf1 -all").audit(&["mine"]);
        expect(&report, "dkim.mine", Status::Fail); // the caller said it exists
        let search = finding(&report, "dkim.search");
        assert_eq!(search.status, Status::Unknown);
        assert!(search.observed.contains("mine, clk"));
        assert!(
            search
                .detail
                .contains("does not mean the domain has no DKIM")
        );
        assert_eq!(
            report.dkim_selectors_tried.len(),
            1 + WELL_KNOWN_SELECTORS.len()
        );
    }

    #[test]
    fn dkim_revoked_common_selectors_are_one_warning_and_not_a_key() {
        let zone = Zone::mail("v=spf1 -all")
            .txt("k1._domainkey.example.com", &["v=DKIM1; p="])
            .txt("k2._domainkey.example.com", &["v=DKIM1; p="]);
        let report = zone.audit(&[]);
        expect(&report, "dkim.revoked", Status::Warn);
        assert!(
            finding(&report, "dkim.revoked")
                .observed
                .ends_with("k1, k2")
        );
        expect(&report, "dkim.search", Status::Unknown);
        expect(&zone.audit(&["k1"]), "dkim.k1", Status::Fail);
    }

    // ── Reading responses ──

    fn response(code: ResponseCode) -> Message {
        let mut m = Message::new(0, MessageType::Response, OpCode::Query);
        m.metadata.response_code = code;
        m
    }

    #[test]
    fn responses_that_are_not_the_domains_own_are_failures() {
        let nodata = response(ResponseCode::NoError);
        assert_eq!(Answer::from_message(Kind::Txt, &nodata), Answer::NoData);

        // AdGuard DNS answers a blocked domain's TXT like this.
        let mut filtered = nodata.clone();
        let mut edns = Edns::new();
        edns.options_mut()
            .insert(EdnsOption::Unknown(15, vec![0, 17]));
        filtered.set_edns(edns);
        let mut truncated = nodata;
        truncated.metadata.truncation = true;
        for bad in [
            filtered,
            truncated,
            response(ResponseCode::ServFail),
            response(ResponseCode::NXDomain), // no SOA
        ] {
            let answer = Answer::from_message(Kind::Txt, &bad);
            assert!(matches!(answer, Answer::Failed(_)), "{answer:?}");
        }

        let mut gone = response(ResponseCode::NXDomain);
        let root = Name::root();
        gone.authorities.push(Record::from_rdata(
            root.clone(),
            60,
            RData::SOA(SOA::new(root.clone(), root, 1, 1, 1, 1, 1)),
        ));
        assert_eq!(Answer::from_message(Kind::Txt, &gone), Answer::NxDomain);
    }

    #[test]
    fn names() {
        assert!(valid_name("_dmarc.example.com"));
        for bad in [
            "",
            "a..b",
            "exa mple.com",
            "ex\u{e1}mple.com",
            "http://example.com",
        ] {
            assert!(!valid_name(bad), "{bad}");
        }
        assert!(!valid_name(&"a".repeat(64)));
    }
}

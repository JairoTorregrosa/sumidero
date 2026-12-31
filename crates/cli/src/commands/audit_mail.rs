//! `sumidero audit mail <domain>` — SPF, DMARC and DKIM as published in
//! DNS, asked through the configured encrypted upstreams.

use std::fmt::Write as _;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use sumidero_core::config::Config;
use sumidero_core::mailauth::{
    Answer, Answers, Question, Report, Status, Step, evaluate, normalize, valid_name,
};
use sumidero_core::upstream::{UpstreamConfig, UpstreamPool};
use tokio::task::JoinSet;

use super::load_config;
use crate::output::{emit_code, fail};

const COMMAND: &str = "audit-mail";
/// Far above what a record within SPF's own limits needs. Past it the
/// answers count as failed, so a hostile record ends in `unknown`
/// instead of thousands of queries.
const MAX_QUESTIONS: usize = 300;

pub fn run(config: &Path, json: bool, domain: &str, selectors: &[String]) -> ExitCode {
    let name = normalize(domain);
    if !name.contains('.') || !valid_name(&name) {
        let message = format!(
            "{domain:?} is not a domain name (example.com; internationalized names in xn-- form)"
        );
        return fail(json, COMMAND, &message, 2);
    }
    let selectors: Vec<String> = selectors.iter().map(|s| normalize(s)).collect();
    if let Some(bad) = selectors
        .iter()
        .find(|s| !valid_name(&format!("{s}._domainkey.{name}")))
    {
        let message = format!("{bad:?} is not a valid DKIM selector for {name}");
        return fail(json, COMMAND, &message, 2);
    }
    let cfg = match load_config(config) {
        Ok(c) => c,
        Err(e) => return fail(json, COMMAND, &e, 1),
    };
    let runtime = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(e) => return fail(json, COMMAND, &e.to_string(), 1),
    };
    let report = match runtime.block_on(audit(&cfg, &name, &selectors)) {
        Ok(r) => r,
        Err(e) => return fail(json, COMMAND, &e, 1),
    };

    let code = if report.count(Status::Fail) > 0 {
        ExitCode::from(9)
    } else if report.count(Status::Unknown) > 0 {
        ExitCode::from(10)
    } else {
        ExitCode::SUCCESS
    };
    let payload = json!({
        "domain": report.domain,
        "summary": {
            "pass": report.count(Status::Pass),
            "warn": report.count(Status::Warn),
            "fail": report.count(Status::Fail),
            "unknown": report.count(Status::Unknown),
        },
        "findings": report.findings,
        "dkim_selectors_tried": report.dkim_selectors_tried,
    });
    emit_code(json, COMMAND, payload, &human(&report), code)
}

async fn audit(cfg: &Config, domain: &str, selectors: &[String]) -> Result<Report, String> {
    let pool = UpstreamPool::new(&UpstreamConfig {
        urls: cfg.upstreams.servers.clone(),
        backup_urls: cfg.upstreams.backup.clone(),
        bootstrap_ips: cfg.upstreams.bootstrap.clone(),
        timeout_ms: cfg.upstreams.timeout_ms,
        extra_roots: cfg.extra_roots().map_err(|e| e.to_string())?,
        // One round of attempts: someone is waiting for the answer.
        connect_budget: Duration::from_millis(cfg.upstreams.timeout_ms),
    })
    .await
    .map_err(|e| e.to_string())?;
    let pool = Arc::new(pool);

    let mut answers = Answers::new();
    loop {
        let questions = match evaluate(domain, selectors, &answers) {
            Step::Done(report) => return Ok(report),
            Step::Need(questions) => questions,
        };
        let mut tasks = JoinSet::new();
        for question in questions {
            if answers.len() + tasks.len() >= MAX_QUESTIONS {
                let why = format!("not asked: over {MAX_QUESTIONS} DNS queries");
                answers.insert(question, Answer::Failed(why));
                continue;
            }
            let pool = Arc::clone(&pool);
            tasks.spawn(async move {
                let answer = ask(&pool, &question).await;
                (question, answer)
            });
        }
        while let Some(done) = tasks.join_next().await {
            let (question, answer) = done.map_err(|e| e.to_string())?;
            answers.insert(question, answer);
        }
    }
}

async fn ask(pool: &UpstreamPool, question: &Question) -> Answer {
    let message = match question.to_message() {
        Ok(m) => m,
        Err(e) => return Answer::Failed(e),
    };
    match pool.resolve(&message).await {
        Ok(response) => Answer::from_message(question.kind, &response),
        Err(e) => Answer::Failed(e.to_string().replace("\n  - ", " ")),
    }
}

/// DNS text is written by strangers: control characters must not reach
/// the terminal.
fn printable(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { '\u{fffd}' } else { c })
        .collect()
}

fn human(report: &Report) -> String {
    let mut out = format!(
        "{}: {} pass, {} warn, {} fail, {} unknown",
        report.domain,
        report.count(Status::Pass),
        report.count(Status::Warn),
        report.count(Status::Fail),
        report.count(Status::Unknown),
    );
    for f in &report.findings {
        let _ = write!(
            out,
            "\n{:<8} {}: {}\n         {}",
            f.status.as_str(),
            f.check,
            printable(&f.observed),
            printable(&f.detail)
        );
        if let Some(p) = &f.publish {
            let _ = write!(
                out,
                "\n         publish: {} {} \"{}\"",
                p.name,
                p.rtype,
                printable(&p.value)
            );
        }
    }
    out
}

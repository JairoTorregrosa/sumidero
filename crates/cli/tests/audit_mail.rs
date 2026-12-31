//! `sumidero audit mail` (the shipped binary) against a real `DoH`
//! upstream from `sumidero-testkit`.

use std::process::Command;
use std::sync::Arc;

use serde_json::Value;
use sumidero_testkit::{DnsUpstream, Mode, Pki};

struct World {
    _pki: Arc<Pki>,
    upstream: DnsUpstream,
    dir: tempfile::TempDir,
}

impl World {
    async fn new() -> Self {
        let pki = Arc::new(Pki::new());
        let upstream = DnsUpstream::start(Arc::clone(&pki)).await;
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("list.txt"), "||blocked.test^\n").unwrap();
        std::fs::write(
            dir.path().join("config.toml"),
            format!(
                "[server]\nbind = [\"127.0.0.1:5399\"]\nallow = [\"127.0.0.0/8\"]\n\n\
                 [filtering]\nlist_dir = \"{d}/lists\"\n\n\
                 [[filtering.lists]]\nname = \"local\"\npath = \"{d}/list.txt\"\n\n\
                 [upstreams]\nservers = [\"{up}\"]\nbootstrap = [\"127.0.0.1\"]\ntimeout_ms = 2000\n\n\
                 [database]\npath = \"{d}/sumidero.sqlite\"\n\n\
                 [tls]\nextra_roots = [\"{ca}\"]\n",
                d = dir.path().display(),
                up = upstream.doh_url(),
                ca = pki.ca_pem_path().display(),
            ),
        )
        .unwrap();
        Self {
            _pki: pki,
            upstream,
            dir,
        }
    }

    async fn run(&self, args: &[&str]) -> (Option<i32>, String) {
        let out = tokio::process::Command::from(Command::new(env!("CARGO_BIN_EXE_sumidero")))
            .arg("--config")
            .arg(self.dir.path().join("config.toml"))
            .args(["audit", "mail"])
            .args(args)
            .output()
            .await
            .unwrap();
        (
            out.status.code(),
            String::from_utf8(out.stdout).unwrap().trim().to_owned(),
        )
    }

    async fn json(&self, args: &[&str]) -> (Option<i32>, Value) {
        let (code, text) = self.run(&[args, &["--json"]].concat()).await;
        let v: Value = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{e}: {text}"));
        assert_eq!(v["schema"], "v1");
        assert_eq!(v["command"], "audit-mail");
        (code, v)
    }
}

fn finding<'v>(report: &'v Value, check: &str) -> &'v Value {
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["check"] == check)
        .unwrap_or_else(|| panic!("no {check} in {report:#}"))
}

#[tokio::test(flavor = "multi_thread")]
async fn audits_over_the_configured_upstream_with_semantic_exit_codes() {
    let w = World::new().await;
    let up = &w.upstream;
    up.add_mx("example.com", &["mx.example.com."]);
    up.add_txt(
        "example.com",
        &["v=spf1 include:_spf.example.net -all", "unrelated"],
    );
    up.add_txt("_spf.example.net", &["v=spf1 ip4:192.0.2.0/24 ~all"]);
    up.add_txt(
        "_dmarc.example.com",
        &["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"],
    );
    // Over 255 bytes with the filler tag: two strings on the wire.
    let ed25519 = "v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";
    let key = format!("n={}; {ed25519}", "x".repeat(250));
    up.add_txt("mine._domainkey.example.com", &[&key]);

    let (code, sound) = w.json(&["Example.com.", "--selector", "mine"]).await;
    assert_eq!(code, Some(0), "{sound:#}");
    assert_eq!(sound["domain"], "example.com");
    assert_eq!(sound["summary"]["fail"], 0);
    assert_eq!(finding(&sound, "dkim.mine")["observed"], "Ed25519");
    assert_eq!(finding(&sound, "spf.lookups")["observed"], "1 DNS lookups");

    let (code, no_selector) = w.json(&["example.com"]).await;
    assert_eq!(code, Some(10), "no key among the common selectors");
    assert_eq!(finding(&no_selector, "dkim.search")["status"], "unknown");

    // The testkit knows no records for a name it was not given: it exists
    // and has no MX, which does not say that it sends nothing.
    let (_, unclear) = w.json(&["example.net"]).await;
    let publish = &finding(&unclear, "spf.record")["publish"];
    assert_eq!(*publish, Value::Null, "{unclear:#}");

    up.add_mx("example.org", &["."]);
    let (code, bare) = w.json(&["example.org"]).await;
    assert_eq!(code, Some(9));
    let spf = &finding(&bare, "spf.record")["publish"];
    assert_eq!(spf["name"], "example.org");
    assert_eq!(spf["type"], "TXT");
    assert_eq!(spf["value"], "v=spf1 -all");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_lookup_is_unknown_not_missing() {
    let w = World::new().await;
    w.upstream.add_mx("example.com", &["mx.example.com."]);
    w.upstream.add_txt("example.com", &["v=spf1 mx -all"]);
    w.upstream.add_servfail("_dmarc.example.com");
    let (code, one) = w.json(&["example.com"]).await;
    assert_eq!(code, Some(10), "{one:#}");
    assert_eq!(finding(&one, "dmarc.record")["status"], "unknown");
    assert_eq!(finding(&one, "spf.record")["status"], "pass");

    w.upstream.set_mode(Mode::ServFail);
    let (code, all) = w.json(&["example.com"]).await;
    assert_eq!(code, Some(10));
    for f in all["findings"].as_array().unwrap() {
        assert_eq!(f["status"], "unknown", "{f}");
        assert_eq!(f["publish"], Value::Null, "{f}");
    }
}

/// Every record includes 40 more: followed freely, 1,600 queries by the
/// second level.
#[tokio::test(flavor = "multi_thread")]
async fn a_hostile_spf_tree_does_not_multiply_queries() {
    let w = World::new().await;
    let includes = |prefix: &str| {
        let list: Vec<String> = (0..40)
            .map(|i| format!("include:{prefix}{i}.example.net"))
            .collect();
        format!("v=spf1 {} -all", list.join(" "))
    };
    w.upstream.add_mx("example.com", &["mx.example.com."]);
    w.upstream.add_txt("example.com", &[&includes("a")]);
    for i in 0..40 {
        let name = format!("a{i}.example.net");
        w.upstream.add_txt(&name, &[&includes(&format!("b{i}-"))]);
        for j in 0..40 {
            let name = format!("b{i}-{j}.example.net");
            w.upstream
                .add_txt(&name, &[&includes(&format!("c{i}-{j}-"))]);
        }
    }
    let (code, v) = w.json(&["example.com"]).await;
    assert_eq!(code, Some(9), "{v:#}");
    assert_eq!(finding(&v, "spf.lookups")["status"], "fail");
    let asked = w.upstream.queries();
    assert!(asked <= 320, "{asked} queries");
}

#[tokio::test(flavor = "multi_thread")]
async fn human_output_shows_the_record_to_publish_and_no_control_characters() {
    let w = World::new().await;
    w.upstream.add_mx("example.org", &["."]);
    w.upstream
        .add_txt("_dmarc.example.org", &["v=DMARC1; p=\u{1b}[2J"]);
    let (code, text) = w.run(&["example.org"]).await;
    assert_eq!(code, Some(9));
    assert!(
        text.contains("publish: example.org TXT \"v=spf1 -all\""),
        "{text}"
    );
    assert!(!text.contains('\u{1b}'), "{text:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn input_that_is_not_a_name_is_a_usage_error() {
    let w = World::new().await;
    for args in [
        &["https://example.com"][..],
        &["localhost"],
        &["example.com", "--selector", "a b"],
    ] {
        let (code, v) = w.json(args).await;
        assert_eq!(code, Some(2), "{args:?}");
        assert!(v["error"].is_string());
    }
    assert_eq!(w.upstream.queries(), 0);
}

//! `sumidero stats` — aggregates over a time window.

use std::fmt::Write as _;
use std::path::Path;
use std::process::ExitCode;

use serde_json::json;
use sumidero_core::config::ListCategory;
use sumidero_core::db::Stats;

use super::{load_config, open_db, unix_now};
use crate::output::{emit, fail};

/// Blocks by category, then one line per device that asked for a threat
/// or for a way around this resolver.
fn security_text(stats: &Stats) -> String {
    let mut text = String::new();
    if !stats.blocked_by_category.is_empty() {
        let parts: Vec<_> = stats
            .blocked_by_category
            .iter()
            .map(|(c, n)| format!("{} {n}", c.map_or("uncategorized", ListCategory::as_str)))
            .collect();
        let _ = write!(text, "\nblocked by category: {}", parts.join(", "));
    }
    for d in &stats.flagged_devices {
        let _ = write!(
            text,
            "\n{}: {} blocked {} times, last {}",
            d.category.as_str(),
            d.client,
            d.queries,
            d.last_qname
        );
    }
    text
}

pub fn run(config: &Path, json: bool, hours: u32) -> ExitCode {
    let cfg = match load_config(config) {
        Ok(c) => c,
        Err(e) => return fail(json, "stats", &e, 1),
    };
    let db = match open_db(&cfg) {
        Ok(d) => d,
        Err(e) => return fail(json, "stats", &e, 1),
    };
    let since = unix_now() - i64::from(hours) * 3600;
    let stats = match db.stats(since) {
        Ok(s) => s,
        Err(e) => return fail(json, "stats", &e.to_string(), 1),
    };

    let payload = json!({
        "window_hours": hours,
        "total": stats.total,
        "blocked": stats.blocked,
        "excepted": stats.excepted,
        "rewritten": stats.rewritten,
        "cache_hits": stats.cache_hits,
        "stale_hits": stats.stale_hits,
        "upstream_failures": stats.upstream_failures,
        "failure_cached": stats.failure_cached,
        "top_queried": stats.top_queried,
        "top_blocked": stats.top_blocked,
        "blocked_by_category": stats
            .blocked_by_category
            .iter()
            .map(|(c, n)| json!({ "category": c, "count": n }))
            .collect::<Vec<_>>(),
        "flagged_devices": stats
            .flagged_devices
            .iter()
            .map(|d| {
                json!({
                    "client": d.client,
                    "category": d.category,
                    "queries": d.queries,
                    "last_qname": d.last_qname,
                    "last_ts": d.last_ts,
                })
            })
            .collect::<Vec<_>>(),
    });
    let human = format!(
        "last {hours}h: {} queries, {} blocked, {} excepted, {} safe-search rewrites, \
         {} cache hits, {} stale hits, {} upstream failures, {} held failures",
        stats.total,
        stats.blocked,
        stats.excepted,
        stats.rewritten,
        stats.cache_hits,
        stats.stale_hits,
        stats.upstream_failures,
        stats.failure_cached
    ) + &security_text(&stats);
    emit(json, "stats", payload, &human)
}

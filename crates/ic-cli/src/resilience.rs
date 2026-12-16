//! Offline policy drills. Only public inventory metadata goes through stdin.
use ic_json::Json;
use ic_ontology::{Assumption, Assumptions, Intent};
use ironcrypto::resilience::Profile;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
};

const LIMIT: u64 = 8 * 1024 * 1024;
const OWF: Assumptions = Assumptions::EMPTY.with(Assumption::OneWayFunctions);
type Response = Result<Json, String>;

pub fn run(args: &[&str]) -> Result<String, String> {
    let (cmd, rest) = args.split_first().ok_or("missing resilience subcommand")?;
    let mut args = rest.iter().copied();
    let mut opts = BTreeMap::new();
    let mut failed = Assumptions::EMPTY;
    while let Some(k) = args.next() {
        let v = match (*cmd, k) {
            (_, "--json") | ("inventory" | "assess", "--scanner" | "--ironkeys") => "",
            ("simulate", "--without") => {
                let a = args
                    .next()
                    .and_then(Assumption::from_id)
                    .ok_or("unknown or missing assumption")?;
                failed = failed.with(a);
                continue;
            }
            ("key-budget", "--days" | "--frames" | "--bytes" | "--directions")
            | ("assess", "--scenario")
            | ("simulate", "--profile") => args.next().ok_or("missing argument")?,
            _ => return Err(format!("invalid resilience option: {k}")),
        };
        if opts.insert(k, v).is_some() {
            return Err(format!("duplicate option: {k}"));
        }
    }
    let result = match *cmd {
        "key-budget" => budget(&opts)?,
        "simulate" => {
            let profile = opts.get("--profile").copied().unwrap_or("standard");
            if failed.is_empty() && !opts.contains_key("--profile") {
                return Err("specify --without or --profile".into());
            }
            simulate(profile, failed)?
        }
        "assess" | "inventory" => {
            if *cmd == "assess" && opts.get("--scenario") != Some(&"p-equals-np") {
                return Err("use --scenario p-equals-np".into());
            }
            let source = match (
                opts.contains_key("--scanner"),
                opts.contains_key("--ironkeys"),
            ) {
                (true, true) => return Err("select one inventory source".into()),
                (true, false) => Some("scanner"),
                (false, true) => Some("ironkeys"),
                _ => None,
            };
            let report = if let Some(source) = source {
                let mut s = String::new();
                std::io::stdin()
                    .take(LIMIT + 1)
                    .read_to_string(&mut s)
                    .map_err(|e| e.to_string())?;
                inventory(source, &s)?
            } else {
                let entries = ic_ontology::all().iter().map(|e| row(e.id)).collect();
                Json::object([
                    ("scope", Json::str("registry-only")),
                    ("entries", Json::Array(entries)),
                ])
            };
            if *cmd == "inventory" {
                report
            } else {
                Json::object([
                ("scenario",Json::str("p-equals-np")),("inventory",report),
                ("simulation",simulate("standard",OWF)?),
                ("prerequisites",Json::str("independent physical entropy, offline provisioning, trusted counters and trusted endpoints required; not assessed")),
            ])
            }
        }
        _ => return Err("unknown resilience subcommand".into()),
    };
    Ok(result.to_string())
}

fn simulate(name: &str, mut failed: Assumptions) -> Response {
    let profile = match name {
        "standard" => Profile::Standard,
        "post-quantum" => Profile::PostQuantum,
        "diversified" => Profile::Diversified,
        "information-theoretic" => {
            failed = failed.union(OWF);
            Profile::InformationTheoretic
        }
        "lockdown" => Profile::Lockdown,
        _ => return Err("unknown resilience profile".into()),
    };
    let choices = Intent::ALL
        .iter()
        .map(|&intent| {
            let choice = profile.choose(intent, failed);
            Json::object([
                ("intent", Json::str(intent.id())),
                (
                    "status",
                    Json::str(if choice.is_ok() {
                        "selected"
                    } else {
                        "refused"
                    }),
                ),
                (
                    "primary",
                    choice.map(|e| Json::str(e.id)).unwrap_or(Json::Null),
                ),
            ])
        })
        .collect();
    Ok(Json::object([
        ("profile", Json::str(name)),
        (
            "excluded",
            Json::Array(failed.iter().map(|a| Json::str(a.id())).collect()),
        ),
        ("intents", Json::Array(choices)),
        ("changes_runtime", Json::Bool(false)),
    ]))
}

fn budget(opts: &BTreeMap<&str, &str>) -> Response {
    let positive = |key: &str, default: &str| {
        opts.get(key)
            .copied()
            .unwrap_or(default)
            .parse::<u64>()
            .ok()
            .filter(|n| *n != 0)
            .ok_or_else(|| format!("positive integer required for {key}"))
    };
    let days = positive("--days", "")?;
    let width = positive("--bytes", "1024")?;
    let frames = positive("--frames", "1")?;
    let directions = positive("--directions", "2")?;
    if directions > 2 {
        return Err("directions must be 1 or 2".into());
    }
    let page = width
        .checked_mul(2)
        .and_then(|n| n.checked_add(ic_core::its::PAGE_OVERHEAD as u64))
        .ok_or("page overflow")?;
    let count = days.checked_mul(frames).ok_or("frame count overflow")?;
    let one = page.checked_mul(count).ok_or("book overflow")?;
    let entropy = one
        .checked_mul(8)
        .and_then(|n| n.checked_add(256))
        .ok_or("entropy overflow")?;
    let total = one.checked_mul(directions).ok_or("budget overflow")?;
    // Exact integers, even above the JSON implementation's f64 precision.
    Ok(Json::object([
        ("page_bytes", Json::str(page.to_string())),
        ("frames_per_direction", Json::str(count.to_string())),
        ("bytes_per_direction", Json::str(one.to_string())),
        ("directions", Json::str(directions.to_string())),
        (
            "min_entropy_bits_per_direction",
            Json::str(entropy.to_string()),
        ),
        ("bytes_per_endpoint", Json::str(total.to_string())),
    ]))
}

fn row(id: &str) -> Json {
    let entry = ic_ontology::get(id);
    let status = match ic_ontology::stands(id, OWF) {
        Some(false) => "affected",
        Some(true) => "conditional",
        None => "unknown",
    };
    Json::object([
        ("id", Json::str(id)),
        ("under_p_equals_np", Json::str(status)),
        (
            "implementation",
            entry
                .map(|e| Json::str(e.status.id()))
                .unwrap_or(Json::Null),
        ),
        (
            "assumptions",
            Json::Array(
                ic_ontology::rests_on(id)
                    .into_iter()
                    .flat_map(|a| a.iter())
                    .map(|a| Json::str(a.id()))
                    .collect(),
            ),
        ),
    ])
}

fn inventory(source: &str, input: &str) -> Response {
    if input.len() as u64 > LIMIT {
        return Err("inventory exceeds 8 MiB".into());
    }
    let doc = ic_json::parse_strict(input)?;
    let (schema, list, field) = if source == "scanner" {
        ("ironcompliancescanner-scan/0", "findings", "subject")
    } else {
        ("ironkeys-resilience/1", "keys", "algorithm")
    };
    if doc.get("schema").and_then(Json::as_str) != Some(schema) {
        return Err("unsupported inventory schema".into());
    }
    let entries = doc
        .get(list)
        .and_then(Json::as_array)
        .ok_or("missing inventory array")?;
    if entries.len() > 50000 {
        return Err("inventory too large".into());
    }
    let mut ids = BTreeSet::new();
    let mut unknown = 0u32;
    for record in entries {
        let s = record
            .get(field)
            .and_then(Json::as_str)
            .ok_or("missing algorithm or subject")?;
        if s.len() > 128 {
            return Err("oversized inventory identifier".into());
        }
        // Never echo excerpts, paths, raw subjects or private key handles.
        let canonical = if source == "ironkeys"
            && s.starts_with("slh-dsa-")
            && ic_core::sig::SignatureAlgorithm::from_id(s).is_some()
        {
            "slh-dsa"
        } else {
            s
        };
        if let Some(entry) = ic_ontology::get(canonical) {
            ids.insert(entry.id);
        } else {
            unknown += 1
        }
    }
    let coverage = doc.get("coverage").ok_or("missing coverage")?;
    let complete = coverage
        .get("complete")
        .and_then(Json::as_bool)
        .ok_or("missing coverage status")?;
    let mut gaps = 0;
    if source == "scanner" {
        for k in ["skipped", "unparsed", "excluded"] {
            gaps += coverage
                .get(k)
                .and_then(Json::as_array)
                .ok_or("missing coverage ledger")?
                .len();
        }
    }
    Ok(Json::object([
        ("scope", Json::str(schema)),
        ("reported_complete", Json::Bool(complete)),
        ("coverage_gaps", Json::num(gaps as f64)),
        ("unmapped", Json::num(unknown)),
        (
            "evidence_incomplete",
            Json::Bool(!complete || gaps > 0 || unknown > 0 || ids.is_empty()),
        ),
        ("review_required", Json::Bool(true)),
        ("entries", Json::Array(ids.into_iter().map(row).collect())),
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_and_fail_closed() {
        assert!(run(&["key-budget", "--days", "0"]).is_err());
        assert!(run(&["key-budget", "--days", "18446744073709551615"]).is_err());
        assert!(run(&["simulate", "--without", "typo"]).is_err());
        assert!(run(&["simulate", "--profile", "lockdown"])
            .unwrap()
            .contains("refused"));
        assert!(!run(&["simulate", "--without", "one-way-functions"])
            .unwrap()
            .contains("selected"));
        let b =
            ic_json::parse(&run(&["key-budget", "--days", "2", "--bytes", "10"]).unwrap()).unwrap();
        assert_eq!(
            b.get("bytes_per_endpoint").and_then(Json::as_str),
            Some("308")
        );
    }
    #[test]
    fn coverage_and_unknowns_are_visible() {
        let s = r#"{"schema":"ironcompliancescanner-scan/0","coverage":{"complete":false,"skipped":[{}],"unparsed":[],"excluded":[]},"findings":[{"subject":"aes-256-gcm"},{"subject":"do-not-echo"}]}"#;
        let r = inventory("scanner", s).unwrap().to_string();
        assert!(
            r.contains("affected") && r.contains("review_required") && !r.contains("do-not-echo")
        );
        assert!(inventory("scanner", &s.replace("subject", "ignored")).is_err());
        assert!(inventory("ironkeys", s).is_err());
        assert!(inventory("scanner", "{}").is_err());
        assert!(inventory("scanner", &s.replace("false", "true,\"complete\":false")).is_err());
    }
}

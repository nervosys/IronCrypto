//! `ic` — the command-line and MCP front end for IronCrypto.
//!
//! Every subcommand takes `--json`, because the same tool serves a human
//! reading a terminal and an agent parsing output. `ic mcp` turns the
//! binary into a Model Context Protocol server.

#![forbid(unsafe_code)]

mod lint;
mod mcp;
mod ops;
#[cfg(ic_experimental)]
mod resilience;
mod sbom;
mod timing;

use ic_json::Json;
use std::io::Read;
use std::process::ExitCode;

const USAGE: &str = "\
ic — agentic-first cryptography

USAGE:
    ic <COMMAND> [OPTIONS]

DISCOVERY
    recommend <intent>          Choose an algorithm for a task
        --fips                      Require FIPS-approved algorithms
        --post-quantum              Require quantum resistance
        --aes-hardware              Target has AES acceleration
        --compat                    The rankings before CNSA 2.0 became the default
        --without <assumption>      Exclude everything resting on it (repeatable)
    ontology list               List algorithms
        --class <class>             Filter by kind
        --purpose <purpose>         Filter by security goal
        --fips                      Only approved-mode algorithms
        --available                 Only algorithms built in
    ontology show <algorithm>   Full record for one algorithm
    ontology assumptions [<id>] Hardness assumptions and what a break would affect
    ontology export <format>    json | jsonld | turtle | schema | markdown
    ontology errors             The error vocabulary
    rules                       Rules that hold for every algorithm
    profile <id>                A named suite and what it chooses: cnsa-2.0
    lint <path>...              Find misuses of those rules in Rust source
        --tests                     Include test code, skipped by default
    resilience ...              Experimental; only in a build with --cfg ic_experimental:
    resilience assess --scenario p-equals-np [--scanner | --ironkeys]
    resilience inventory [--scanner | --ironkeys]
    resilience simulate --without <assumption> [--profile <profile>]
    resilience key-budget --days <n> [--bytes <frame> --frames <per-day> --directions <1|2>]
    capabilities                What this build can and cannot do

OPERATIONS
    selftest [algorithm]        Run FIPS known-answer tests
    digest <algorithm>          Hash stdin, print hex
    hmac <algorithm> <hexkey>   Authenticate stdin, print hex
    seal <algorithm> <hexkey> <hexnonce|random>
                                Encrypt stdin, print ciphertext, tag and nonce;
                                'random' draws the nonce (prefer it)
    rand <bytes>                Random bytes from the DRBG, 1 to 1024 of them;
                                `random` is the same command
        --hex                       As hex (the default)
        --base64                    As base64

KEYS
    key inspect                 Identify a DER or PEM key on stdin

INTEGRATION
    mcp                         Serve the Model Context Protocol on stdio

GLOBAL
    --json                      Machine-readable output
    --help                      This message
    --version                   Version information
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();

    match run(&refs) {
        Ok(output) => {
            if !output.is_empty() {
                println!("{output}");
            }
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("ic: {message}");
            ExitCode::FAILURE
        }
    }
}

/// Whether a flag is present.
fn has_flag(args: &[&str], flag: &str) -> bool {
    args.contains(&flag)
}

/// The value following `--name`, if present.
fn opt<'a>(args: &[&'a str], name: &str) -> Option<&'a str> {
    args.iter()
        .position(|a| *a == name)
        .and_then(|i| args.get(i + 1))
        .copied()
        .filter(|v| !v.starts_with("--"))
}

/// Every value given to a repeatable flag, in order.
fn opts<'a>(args: &[&'a str], name: &str) -> Vec<&'a str> {
    let mut out = Vec::new();
    for (i, a) in args.iter().enumerate() {
        if *a == name {
            if let Some(v) = args.get(i + 1).filter(|v| !v.starts_with("--")) {
                out.push(*v);
            }
        }
    }
    out
}

/// Flags that take a following value.
///
/// A flag missing from this list still *works* through `opt`, but its value
/// also leaks into the positional arguments, where it is read as a subcommand
/// or an identifier. That is how `--iterations 60000` came to be parsed as a
/// timing target. The list is checked against the source by a test, so adding
/// a valued flag and forgetting to list it fails the build rather than
/// producing a confusing error at run time.
const VALUED_FLAGS: &[&str] = &[
    "--algorithm",
    "--class",
    "--framework",
    "--iterations",
    "--purpose",
    "--state",
    "--without",
];

/// Positional arguments, in order, excluding flags and their values.
#[allow(clippy::manual_pattern_char_comparison)]
fn positionals<'a>(args: &[&'a str]) -> Vec<&'a str> {
    let valued = VALUED_FLAGS;
    let mut out = Vec::new();
    let mut skip_next = false;
    for a in args {
        if skip_next {
            skip_next = false;
            continue;
        }
        if valued.contains(a) {
            skip_next = true;
            continue;
        }
        if a.starts_with("--") {
            continue;
        }
        out.push(*a);
    }
    out
}

fn read_stdin() -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    std::io::stdin()
        .read_to_end(&mut buf)
        .map_err(|e| format!("reading stdin: {e}"))?;
    Ok(buf)
}

/// Execute a command line, returning the text to print.
pub fn run(args: &[&str]) -> Result<String, String> {
    if args.is_empty() || has_flag(args, "--help") || args[0] == "help" {
        return Ok(USAGE.to_string());
    }
    if has_flag(args, "--version") || args[0] == "version" {
        return Ok(format!(
            "ic {} (ontology {}, backend {})",
            ironcrypto::VERSION,
            ic_ontology::ONTOLOGY_VERSION,
            ic_ontology::runtime::backend().id()
        ));
    }

    let want_json = has_flag(args, "--json");
    let pos = positionals(args);

    match pos.first().copied().unwrap_or("") {
        #[cfg(ic_experimental)]
        "resilience" => {
            // The subcommand and its options follow the word; flags given
            // before it (`ic --json resilience inventory`) are passed on too.
            let at = args.iter().position(|a| *a == "resilience").unwrap_or(0);
            let mut sub = args[at + 1..].to_vec();
            sub.extend_from_slice(&args[..at]);
            resilience::run(&sub)
        }
        #[cfg(not(ic_experimental))]
        "resilience" => Err("`resilience` is experimental and is built only with \
             RUSTFLAGS=\"--cfg ic_experimental\"; see docs/RESILIENCE.md"
            .into()),
        "recommend" => {
            let intent = pos
                .get(1)
                .copied()
                .ok_or_else(|| format!("recommend needs an intent: {}", ops::intent_list()))?;
            let result = ops::recommend_json(
                intent,
                has_flag(args, "--fips"),
                has_flag(args, "--post-quantum"),
                has_flag(args, "--aes-hardware"),
                has_flag(args, "--compat"),
                &opts(args, "--without"),
            )?;
            Ok(if want_json {
                result.to_string()
            } else {
                render_recommendation(&result)
            })
        }

        "timing" => {
            let iterations = opt(args, "--iterations")
                .map(|s| {
                    s.parse::<usize>()
                        .map_err(|_| "--iterations wants a number".to_string())
                })
                .transpose()?
                .unwrap_or(100_000);
            let json = timing::run(pos.get(1).copied(), iterations)?;
            if want_json {
                return Ok(json.to_string());
            }
            let mut out = String::new();
            for r in json.get("results").and_then(|v| v.as_array()).unwrap() {
                let g = |k: &str| r.get(k).and_then(|v| v.as_str()).unwrap_or("");
                let t = r.get("t").and_then(|v| v.as_f64()).unwrap_or(0.0);
                let flag = if r.get("asExpected").and_then(|v| v.as_bool()) == Some(true) {
                    " "
                } else {
                    "!"
                };
                out.push_str(&format!(
                    "{} {:<16} t = {:>10.2}   {:<24} {}
",
                    flag,
                    g("target"),
                    t,
                    g("verdict"),
                    g("classes")
                ));
            }
            out.push_str(&format!(
                "
{}
",
                json.get("interpretation")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
            ));
            Ok(out)
        }

        "sbom" => {
            // Always JSON: an SBOM is consumed by tooling, and a human-readable
            // variant would be a second document that could disagree with it.
            Ok(sbom::cyclonedx().to_string())
        }

        "ontology" => match pos.get(1).copied().unwrap_or("") {
            "list" => {
                let entries = ops::list(
                    opt(args, "--class"),
                    opt(args, "--purpose"),
                    has_flag(args, "--fips"),
                    has_flag(args, "--available"),
                )?;
                if want_json {
                    return Ok(
                        Json::Array(entries.iter().map(|e| ops::entry_json(e)).collect())
                            .to_string(),
                    );
                }
                let mut out = String::new();
                for e in &entries {
                    out.push_str(&format!(
                        "{:<32} {:<14} {:<22} {}\n",
                        e.id,
                        e.class.id(),
                        format!("{} / {}", e.fips.id(), e.status.id()),
                        e.summary
                    ));
                }
                out.push_str(&format!("\n{} algorithm(s)", entries.len()));
                Ok(out)
            }
            "show" => {
                let name = pos
                    .get(2)
                    .copied()
                    .ok_or("ontology show needs an algorithm")?;
                let e = ic_ontology::get(name)
                    .ok_or_else(|| format!("unknown algorithm '{name}'; try `ic ontology list`"))?;
                Ok(if want_json {
                    ops::entry_detail_json(e).to_string()
                } else {
                    render_entry(e)
                })
            }
            "assumptions" => {
                let json = ops::assumptions_json(pos.get(2).copied())?;
                if want_json {
                    return Ok(json.to_string());
                }
                let mut out = String::new();
                for a in json.get("assumptions").and_then(|v| v.as_array()).unwrap() {
                    let g = |k: &str| a.get(k).and_then(|v| v.as_str()).unwrap_or("");
                    let hit: Vec<&str> = a
                        .get("affected")
                        .and_then(|v| v.as_array())
                        .unwrap()
                        .iter()
                        .filter_map(|v| v.as_str())
                        .collect();
                    out.push_str(&format!("{:<16} {}\n", g("id"), g("summary")));
                    out.push_str(&format!("{:<16} {}\n\n", "", hit.join(", ")));
                }
                out.push_str(&format!(
                    "Unconditional (no hardness assumption): {}",
                    ic_ontology::assumptions::UNCONDITIONAL.join(", ")
                ));
                Ok(out)
            }
            "controls" => {
                let json = ops::controls_json(
                    opt(args, "--framework"),
                    opt(args, "--algorithm"),
                    opt(args, "--state"),
                )?;
                if want_json {
                    return Ok(json.to_string());
                }
                let mut out = String::new();
                for c in json.get("controls").and_then(|v| v.as_array()).unwrap() {
                    let g = |k: &str| c.get(k).and_then(|v| v.as_str()).unwrap_or("");
                    let state = c
                        .get("compliance")
                        .and_then(|x| x.get("state"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    out.push_str(&format!(
                        "{:<18} {:<8} {:<16} {}\n",
                        g("id"),
                        g("framework"),
                        state,
                        g("title")
                    ));
                }
                let t = json.get("totals").unwrap();
                let num = |k: &str| t.get(k).and_then(|v| v.as_f64()).unwrap_or(0.0);
                out.push_str(&format!(
                    "\n{} met, {} partial, {} unmet, {} not applicable",
                    num("met"),
                    num("partial"),
                    num("unmet"),
                    num("notApplicable")
                ));
                // The unmet list is printed rather than left to a filter. A
                // compliance summary quoted without its gaps is worse than none.
                if let Some(unmet) = json.get("unmet").and_then(|v| v.as_array()) {
                    if !unmet.is_empty() {
                        let ids: Vec<&str> = unmet.iter().filter_map(|v| v.as_str()).collect();
                        out.push_str(&format!("\nNOT SATISFIED: {}", ids.join(", ")));
                    }
                }
                if json.get("fipsValidated").and_then(|v| v.as_bool()) != Some(true) {
                    out.push_str(
                        "\nIronCrypto is NOT FIPS-validated. Practices requiring validated \
                         cryptography are not satisfied.",
                    );
                }
                Ok(out)
            }
            "control" => {
                let name = pos
                    .get(2)
                    .copied()
                    .ok_or("ontology control needs an id, e.g. CWE-327 or SC.L2-3.13.11")?;
                let json = ops::control_lookup_json(name)?;
                if want_json {
                    return Ok(json.to_string());
                }
                Ok(render_control(&json))
            }
            "standards" => {
                let json = ops::standards_json(opt(args, "--algorithm"))?;
                if want_json {
                    return Ok(json.to_string());
                }
                let mut out = String::new();
                let docs = json.get("standards").and_then(|d| d.as_array()).unwrap();
                for d in docs {
                    let status = d.get("status").and_then(|v| v.as_str()).unwrap_or("");
                    let reqs = d
                        .get("requirements")
                        .and_then(|v| v.as_array())
                        .map(|a| a.len())
                        .unwrap_or(0);
                    out.push_str(&format!(
                        "{:<14} {:<14} {}  ({} requirement(s))
",
                        d.get("id").and_then(|v| v.as_str()).unwrap_or(""),
                        status,
                        d.get("title").and_then(|v| v.as_str()).unwrap_or(""),
                        reqs
                    ));
                }
                out.push_str(&format!(
                    "
{} document(s)",
                    docs.len()
                ));
                Ok(out)
            }
            "standard" => {
                let name = pos
                    .get(2)
                    .copied()
                    .ok_or("ontology standard needs a citation, e.g. 'FIPS 203'")?;
                let json = ops::standard_lookup_json(name)?;
                if want_json {
                    return Ok(json.to_string());
                }
                Ok(render_standard(&json))
            }
            "requirements" => {
                let json = ops::requirements_json(opt(args, "--state"), opt(args, "--algorithm"))?;
                if want_json {
                    return Ok(json.to_string());
                }
                let mut out = String::new();
                for r in json.get("requirements").and_then(|v| v.as_array()).unwrap() {
                    let c = r.get("compliance").unwrap();
                    out.push_str(&format!(
                        "{:<36} {:<10} {:<16} {}
",
                        r.get("id").and_then(|v| v.as_str()).unwrap_or(""),
                        r.get("obligation").and_then(|v| v.as_str()).unwrap_or(""),
                        c.get("state").and_then(|v| v.as_str()).unwrap_or(""),
                        r.get("statement").and_then(|v| v.as_str()).unwrap_or("")
                    ));
                }
                let t = json.get("totals").unwrap();
                out.push_str(&format!(
                    "
{} met, {} partial, {} unmet, {} not applicable",
                    t.get("met").and_then(|v| v.as_f64()).unwrap_or(0.0),
                    t.get("partial").and_then(|v| v.as_f64()).unwrap_or(0.0),
                    t.get("unmet").and_then(|v| v.as_f64()).unwrap_or(0.0),
                    t.get("notApplicable")
                        .and_then(|v| v.as_f64())
                        .unwrap_or(0.0),
                ));
                Ok(out)
            }
            "export" => {
                let format = pos.get(2).copied().unwrap_or("json");
                match format {
                    "json" => Ok(ic_ontology::export::to_json()),
                    "jsonld" | "json-ld" => Ok(ic_ontology::export::to_json_ld()),
                    "turtle" | "ttl" => Ok(ic_ontology::export::to_turtle()),
                    "schema" => Ok(ic_ontology::export::to_json_schema()),
                    "markdown" | "md" => Ok(ic_ontology::export::to_markdown()),
                    "standards" => Ok(ops::standards_json(None)?.to_string()),
                    other => Err(format!(
                        "unknown format '{other}'; try json, jsonld, turtle, schema, markdown, or standards"
                    )),
                }
            }
            "errors" => {
                if want_json {
                    return Ok(ops::errors_json().to_string());
                }
                let mut out = String::new();
                for d in ic_ontology::errors::catalog() {
                    out.push_str(&format!(
                        "{}\n  {}\n  → {}\n\n",
                        d.id, d.meaning, d.recovery
                    ));
                }
                Ok(out.trim_end().to_string())
            }
            other => Err(format!(
                "unknown ontology subcommand '{other}'; try list, show, export, or errors"
            )),
        },

        "lint" => {
            let paths = &pos[1..];
            if paths.is_empty() {
                return Err("lint needs a file or directory of Rust source".to_string());
            }
            let mut findings = Vec::new();
            for p in paths {
                findings.extend(lint::lint_path(
                    std::path::Path::new(p),
                    has_flag(args, "--tests"),
                )?);
            }
            Ok(if want_json {
                lint::report_json(&findings).to_string()
            } else {
                lint::report_text(&findings)
            })
        }

        "profile" => {
            let id = pos.get(1).copied().unwrap_or("cnsa-2.0");
            if want_json {
                Ok(ops::profile_json(id)?.to_string())
            } else {
                ops::profile_text(id)
            }
        }

        "rules" => Ok(if want_json {
            ops::rules_json().to_string()
        } else {
            ops::rules_text().trim_end().to_string()
        }),

        "capabilities" => {
            let caps = ops::capabilities_json();
            if want_json {
                return Ok(caps.to_string());
            }
            let mut out = format!(
                "IronCrypto {}\n  backend:       {}\n  ontology:      {} ({} algorithms, {} available)\n  module state:  {}\n\n",
                ironcrypto::VERSION,
                ic_ontology::runtime::backend().id(),
                ic_ontology::ONTOLOGY_VERSION,
                ic_ontology::all().len(),
                ic_ontology::all()
                    .iter()
                    .filter(|e| e.status == ic_ontology::ImplStatus::Available)
                    .count(),
                ic_fips::state().id(),
            );
            for c in ic_ontology::runtime::capabilities() {
                out.push_str(&format!(
                    "  [{}] {}\n      {}\n",
                    if c.present { "x" } else { " " },
                    c.id,
                    c.note
                ));
            }
            out.push_str(&format!("\n{}", ic_fips::VALIDATION_STATEMENT));
            Ok(out)
        }

        "selftest" => {
            let report = ops::selftest_json(pos.get(1).copied())?;
            if want_json {
                return Ok(report.to_string());
            }
            match report.get("outcomes") {
                Some(Json::Array(outcomes)) => {
                    let mut out = String::new();
                    for o in outcomes {
                        out.push_str(&format!(
                            "  {} {}\n",
                            if o.get("passed").and_then(|p| p.as_bool()).unwrap_or(false) {
                                "PASS"
                            } else {
                                "FAIL"
                            },
                            o.get("algorithm").and_then(|a| a.as_str()).unwrap_or("?")
                        ));
                    }
                    out.push_str(&format!(
                        "\n{} passed, {} failed; integrity check {}",
                        report.get("passed").and_then(|p| p.as_i64()).unwrap_or(0),
                        report.get("failed").and_then(|f| f.as_i64()).unwrap_or(0),
                        if report
                            .get("integrityCheck")
                            .and_then(|i| i.as_bool())
                            .unwrap_or(false)
                        {
                            "passed"
                        } else {
                            "FAILED"
                        }
                    ));
                    Ok(out)
                }
                _ => Ok(report.to_string()),
            }
        }

        "key" => {
            let sub = pos.get(1).copied().unwrap_or("");
            if sub != "inspect" {
                return Err("usage: ic key inspect".to_string());
            }
            let data = read_stdin()?;
            let json = ops::key_json(&data)?;
            Ok(if want_json {
                json.to_string()
            } else {
                let get = |k: &str| {
                    json.get(k)
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string()
                };
                let mut out = String::new();
                out.push_str(&format!("{} {} key\n", get("algorithm"), get("kind")));
                out.push_str(&format!("  container:  {}\n", get("container")));
                if let Some(label) = json.get("pemLabel").and_then(|v| v.as_str()) {
                    out.push_str(&format!("  pem label:  {label}\n"));
                }
                if let Some(bits) = json.get("bits").and_then(|v| v.as_i64()) {
                    out.push_str(&format!("  size:       {bits} bits\n"));
                }
                if let Some(e) = json.get("publicExponent").and_then(|v| v.as_i64()) {
                    out.push_str(&format!("  exponent:   {e}\n"));
                }
                if let Some(oid) = json.get("oid").and_then(|v| v.as_str()) {
                    out.push_str(&format!("  oid:        {oid}\n"));
                }
                if let Some(id) = json.get("ontologyId").and_then(|v| v.as_str()) {
                    out.push_str(&format!("  ontology:   {id}\n"));
                    out.push_str(&format!("  explain:    ic ontology show {id}\n"));
                }
                out.trim_end().to_string()
            })
        }

        "digest" => {
            let algorithm = pos.get(1).copied().ok_or("digest needs an algorithm")?;
            let data = read_stdin()?;
            let hex = ops::digest_hex(algorithm, &data)?;
            Ok(if want_json {
                Json::object([
                    ("algorithm", Json::str(algorithm)),
                    ("digest", Json::str(hex)),
                ])
                .to_string()
            } else {
                hex
            })
        }

        "hmac" => {
            let algorithm = pos.get(1).copied().ok_or("hmac needs an algorithm")?;
            let key_hex = pos.get(2).copied().ok_or("hmac needs a hex key")?;
            let key =
                ic_core::codec::unhex(key_hex).map_err(|e| format!("key must be hex: {e}"))?;
            let data = read_stdin()?;
            let hex = ops::hmac_hex(algorithm, &key, &data)?;
            Ok(if want_json {
                Json::object([("algorithm", Json::str(algorithm)), ("tag", Json::str(hex))])
                    .to_string()
            } else {
                hex
            })
        }

        "seal" => {
            let algorithm = pos.get(1).copied().ok_or("seal needs an algorithm")?;
            let key = ic_core::codec::unhex(pos.get(2).copied().ok_or("seal needs a hex key")?)
                .map_err(|e| format!("key must be hex: {e}"))?;
            // `random` draws a fresh nonce of the algorithm's length, which is
            // printed with the output; a hex nonce is the caller's to keep
            // unique.
            let nonce = match pos
                .get(3)
                .copied()
                .ok_or("seal needs a hex nonce or 'random'")?
            {
                "random" => ops::random_nonce(algorithm)?,
                hex => ic_core::codec::unhex(hex).map_err(|e| format!("nonce must be hex: {e}"))?,
            };
            let aad = match pos.get(4).copied() {
                Some(text) => {
                    ic_core::codec::unhex(text).map_err(|e| format!("aad must be hex: {e}"))?
                }
                None => Vec::new(),
            };
            let plaintext = read_stdin()?;
            let (ct, tag) = ops::seal_hex(algorithm, &key, &nonce, &aad, &plaintext)?;
            Ok(if want_json {
                Json::object([
                    ("algorithm", Json::str(algorithm)),
                    ("ciphertext", Json::str(ct)),
                    ("tag", Json::str(tag)),
                    ("nonce", Json::str(ic_core::codec::hex(&nonce))),
                ])
                .to_string()
            } else {
                format!(
                    "{ct}
{tag}
{}",
                    ic_core::codec::hex(&nonce)
                )
            })
        }

        // `openssl rand`, for an agent: the count, then how to write it.
        // OpenSSL spells its flags with one dash, so those are taken too.
        "rand" | "random" => {
            let n: usize = pos
                .get(1)
                .copied()
                .ok_or("rand needs a byte count")?
                .parse()
                .map_err(|_| "byte count must be a number".to_string())?;
            let hex = has_flag(args, "--hex") || has_flag(args, "-hex");
            let base64 = has_flag(args, "--base64") || has_flag(args, "-base64");
            if hex && base64 {
                return Err("choose one of --hex and --base64".to_string());
            }
            let encoding = if base64 { "base64" } else { "hex" };
            let text = ops::random_encoded(n, encoding)?;
            Ok(if want_json {
                // The value is under the name of its encoding, so a reader
                // cannot take base64 for hex.
                Json::object([
                    ("bytes", Json::num(n as f64)),
                    ("encoding", Json::str(encoding)),
                    (encoding, Json::str(text)),
                ])
                .to_string()
            } else {
                text
            })
        }

        "mcp" => {
            mcp::serve().map_err(|e| format!("mcp server: {e}"))?;
            Ok(String::new())
        }

        other => Err(format!("unknown command '{other}'\n\n{USAGE}")),
    }
}

fn render_recommendation(r: &Json) -> String {
    let s = |k: &str| r.get(k).and_then(|v| v.as_str()).unwrap_or("");
    match s("status") {
        "ok" => {
            let flag = match r.get("quantumSafe") {
                Some(Json::Bool(false)) => " (not quantum-safe)",
                _ => "",
            };
            let mut out = format!("use: {}{flag}\n  {}\n", s("recommended"), s("rationale"));
            out.push_str(&format!("  call: {}\n", s("rustPath")));
            if let Some(Json::Array(items)) = r.get("mustObserve") {
                if !items.is_empty() {
                    out.push_str("\nmust observe:\n");
                    for c in items {
                        out.push_str(&format!(
                            "  [{}] {}\n      {}\n",
                            c.get("severity").and_then(|v| v.as_str()).unwrap_or(""),
                            c.get("requirement").and_then(|v| v.as_str()).unwrap_or(""),
                            c.get("consequence").and_then(|v| v.as_str()).unwrap_or("")
                        ));
                    }
                }
            }
            if let Some(Json::Array(items)) = r.get("rejected") {
                if !items.is_empty() {
                    out.push_str("\nconsidered and rejected:\n");
                    for x in items {
                        out.push_str(&format!(
                            "  {}: {}\n",
                            x.get("id").and_then(|v| v.as_str()).unwrap_or(""),
                            x.get("reason").and_then(|v| v.as_str()).unwrap_or("")
                        ));
                    }
                }
            }
            out
        }
        "unavailable" => format!(
            "no recommendation.\n\nThe correct algorithm for this request is {}, which is not \
             implemented in this build.\n{}\n\n{}",
            s("correctAnswer"),
            s("explanation"),
            s("notes")
        ),
        _ => format!("no recommendation.\n{}", s("explanation")),
    }
}

/// Render one framework control for a human.
fn render_control(c: &Json) -> String {
    let g = |k: &str| c.get(k).and_then(|v| v.as_str()).unwrap_or("");
    let mut out = String::new();
    out.push_str(&format!("{}  {}\n", g("id"), g("title")));
    out.push_str(&format!("  {}\n\n", g("frameworkName")));
    out.push_str(&format!("{}\n\n", g("description")));
    out.push_str(&format!("Bearing on this library\n  {}\n", g("bearing")));

    let comp = c.get("compliance").unwrap();
    let cg = |k: &str| comp.get(k).and_then(|v| v.as_str()).unwrap_or("");
    out.push_str(&format!("\nStatus: {}\n", cg("state")));
    match cg("state") {
        "met" => out.push_str(&format!(
            "  Evidence: {} in {}\n",
            cg("evidence"),
            cg("file")
        )),
        "partial" => out.push_str(&format!(
            "  Evidence: {} in {}\n  Gap: {}\n",
            cg("evidence"),
            cg("file"),
            cg("gap")
        )),
        _ => out.push_str(&format!("  Reason: {}\n", cg("reason"))),
    }

    for (label, key) in [("Algorithms", "algorithms"), ("Standards", "standards")] {
        if let Some(items) = c.get(key).and_then(|v| v.as_array()) {
            if !items.is_empty() {
                let names: Vec<&str> = items.iter().filter_map(|v| v.as_str()).collect();
                out.push_str(&format!("\n{label}: {}\n", names.join(", ")));
            }
        }
    }
    out
}

/// Render one standard for a human.
///
/// Requirements are shown with their compliance state and, where met, the file
/// that evidences it — so a reader can go and look rather than take the word of
/// this tool.
fn render_standard(d: &Json) -> String {
    let get = |k: &str| d.get(k).and_then(|v| v.as_str()).unwrap_or("");
    let mut out = String::new();
    out.push_str(&format!(
        "{}  {}
",
        get("id"),
        get("title")
    ));
    out.push_str(&format!(
        "  {} / {} / {}
  {}

",
        get("body"),
        d.get("year")
            .and_then(|v| v.as_f64())
            .map(|y| (y as u32).to_string())
            .unwrap_or_default(),
        get("status"),
        get("url")
    ));
    out.push_str(&format!(
        "{}
",
        get("summary")
    ));

    if let Some(algs) = d.get("algorithms").and_then(|v| v.as_array()) {
        if !algs.is_empty() {
            let names: Vec<&str> = algs.iter().filter_map(|a| a.as_str()).collect();
            out.push_str(&format!(
                "
Defines: {}
",
                names.join(", ")
            ));
        }
    }

    if let Some(reqs) = d.get("requirements").and_then(|v| v.as_array()) {
        if !reqs.is_empty() {
            out.push_str(
                "
Requirements
",
            );
            for r in reqs {
                let rg = |k: &str| r.get(k).and_then(|v| v.as_str()).unwrap_or("");
                let c = r.get("compliance").unwrap();
                let cg = |k: &str| c.get(k).and_then(|v| v.as_str()).unwrap_or("");
                out.push_str(&format!(
                    "
  [{}] {} ({} {})
    {}
    Why: {}
",
                    cg("state"),
                    rg("id"),
                    rg("obligation"),
                    format_args!("§{}", rg("section")),
                    rg("statement"),
                    rg("rationale"),
                ));
                match cg("state") {
                    "met" => out.push_str(&format!(
                        "    Evidence: {} in {}\n",
                        cg("evidence"),
                        cg("file")
                    )),
                    // A partial answer is the one worth reading closely, so it
                    // shows both what is there and what is not.
                    "partial" => out.push_str(&format!(
                        "    Evidence: {} in {}\n    Gap: {}\n",
                        cg("evidence"),
                        cg("file"),
                        cg("gap")
                    )),
                    _ => out.push_str(&format!("    Reason: {}\n", cg("reason"))),
                }
            }
        }
    }
    out
}

fn render_entry(e: &ic_ontology::Entry) -> String {
    let mut out = format!("{} ({})\n{}\n\n", e.name, e.id, e.summary);
    out.push_str(&format!("  class:      {}\n", e.class.id()));
    out.push_str(&format!("  family:     {}\n", e.family));
    out.push_str(&format!(
        "  purposes:   {}\n",
        e.purposes
            .iter()
            .map(|p| p.id())
            .collect::<Vec<_>>()
            .join(", ")
    ));
    out.push_str(&format!(
        "  strength:   {} bits classical, {} bits quantum\n",
        e.strength.classical, e.strength.quantum
    ));
    out.push_str(&format!("  fips:       {}\n", e.fips.id()));
    out.push_str(&format!("  status:     {}\n", e.status.id()));
    out.push_str(&format!("  standards:  {}\n", e.standards.join(", ")));
    if !e.rust_path.is_empty() {
        out.push_str(&format!("  call:       {}\n", e.rust_path));
    }

    if !e.params.is_empty() {
        out.push_str("\nparameters:\n");
        for p in e.params {
            out.push_str(&format!(
                "  {:<14} {}..{} {} (recommended {})\n      {}\n",
                p.name,
                p.min,
                if p.max == u64::MAX {
                    "unbounded".to_string()
                } else {
                    p.max.to_string()
                },
                p.unit.id(),
                p.recommended,
                p.note
            ));
        }
    }

    if !e.constraints.is_empty() {
        out.push_str("\nconstraints:\n");
        for c in e.constraints {
            out.push_str(&format!(
                "  [{}] {}\n      {}\n",
                c.severity.id(),
                c.requirement,
                c.consequence
            ));
        }
    }

    if !e.edges.is_empty() {
        out.push_str("\nrelations:\n");
        for edge in e.edges {
            out.push_str(&format!("  {} {}\n", edge.relation.id(), edge.target));
        }
    }

    if !e.example.is_empty() {
        out.push_str(&format!(
            "\nexample:\n  {}\n",
            e.example.replace('\n', "\n  ")
        ));
    }
    if !e.notes.is_empty() {
        out.push_str(&format!("\nnotes:\n  {}\n", e.notes));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn help_and_version_are_available() {
        assert!(run(&[]).unwrap().contains("USAGE"));
        assert!(run(&["--help"]).unwrap().contains("USAGE"));
        assert!(run(&["version"]).unwrap().contains("ic"));
        assert!(run(&["--version"]).unwrap().contains("ontology"));
    }

    #[test]
    #[cfg(ic_experimental)]
    fn resilience_takes_global_flags_before_the_word() {
        // `--json` before the command used to be passed on as the
        // subcommand's own first argument, and `resilience` as its name.
        let after = run(&["resilience", "inventory", "--json"]).unwrap();
        assert_eq!(run(&["--json", "resilience", "inventory"]).unwrap(), after);
        assert!(run(&["--json", "resilience"]).is_err());
    }

    #[test]
    fn unknown_commands_fail_with_guidance() {
        let err = run(&["frobnicate"]).unwrap_err();
        assert!(err.contains("unknown command"));
        assert!(err.contains("USAGE"));
    }

    #[test]
    fn recommend_renders_both_shapes() {
        let human = run(&["recommend", "encrypt-message", "--fips"]).unwrap();
        assert!(human.contains("aes-256-gcm"));
        assert!(human.contains("must observe"));

        let machine = run(&["recommend", "encrypt-message", "--fips", "--json"]).unwrap();
        let parsed = ic_json::parse(&machine).unwrap();
        assert_eq!(
            parsed.get("recommended").unwrap().as_str(),
            Some("aes-256-gcm")
        );
    }

    #[test]
    fn recommend_declines_rather_than_substituting() {
        // Under the CNSA 2.0 default a FIPS policy has no approved hybrid, so
        // it answers P-384, flagged not quantum-safe with how to pair it,
        // rather than ML-DSA-87 or ML-KEM-1024 alone or P-256.
        let out = run(&["recommend", "sign-data", "--fips"]).unwrap();
        assert!(
            out.starts_with("use: ecdsa-p384-sha384 (not quantum-safe)\n"),
            "{out}"
        );
        assert!(
            out.contains("sign with ML-DSA-87 and with ECDSA P-384"),
            "{out}"
        );
        // The entry's constraint says it too, under "must observe".
        assert!(out.contains("Alone this is not quantum-safe."), "{out}");
        // P-256 is listed as passed over, never answered.
        assert!(!out.contains("use: ecdsa-p256"), "{out}");
        assert!(
            out.contains("ecdsa-p256-sha256: Approved, but weaker"),
            "{out}"
        );
        let out = run(&["recommend", "agree-key", "--fips"]).unwrap();
        assert!(
            out.starts_with("use: ecdh-p384 (not quantum-safe)\n"),
            "{out}"
        );
        assert!(out.contains("SP 800-56C"), "{out}");
        // A quantum-safe answer carries no flag.
        let out = run(&["recommend", "encrypt-message", "--fips"]).unwrap();
        assert!(out.starts_with("use: aes-256-gcm\n"), "{out}");
        // Above a quantum floor nothing approved is left, and it declines.
        let out = run(&["recommend", "sign-data", "--fips", "--post-quantum"]).unwrap();
        assert!(out.contains("no recommendation"), "{out}");
        assert!(out.contains("--compat"), "{out}");

        // With --compat an approved implementation is present, and the FIPS
        // policy selects it.
        let out = run(&["recommend", "sign-data", "--fips", "--compat"]).unwrap();
        assert!(out.contains("use: ecdsa-p256-sha256"));
        assert!(!out.contains("use: ed25519"));

        // Post-quantum key agreement now answers, rather than declining: this
        // used to assert "no recommendation" because ML-KEM-768 was not
        // vector-tested, and it is checked against ACVP now.
        let out = run(&["recommend", "agree-key", "--post-quantum"]).unwrap();
        // The category 5 hybrid since 2026-11-30, never ML-KEM alone.
        assert!(out.contains("use: mlkem1024-p384"), "{out}");
        assert!(!out.contains("use: x-wing"), "{out}");
        assert!(!out.contains("use: x25519"), "{out}");
        assert!(!out.contains("use: ml-kem-768"), "{out}");
    }

    /// With no flags each intent answers from the CNSA 2.0 profile, and
    /// --post-quantum gives the same answers but for hash-data, where the
    /// 128-bit quantum floor takes CNSA 2.0's SHA-512 over SHA-384. (ic-cli
    /// is never built approved-only.)
    #[test]
    fn recommend_answers_from_the_cnsa_2_0_profile_by_default() {
        for (intent, want, pq) in [
            ("encrypt-message", "aes-256-gcm", "aes-256-gcm"),
            ("hash-data", "sha2-384", "sha2-512"),
            ("authenticate-message", "hmac-sha2-384", "hmac-sha2-384"),
            ("derive-key", "hkdf-sha2-384", "hkdf-sha2-384"),
            (
                "hash-password",
                "pbkdf2-hmac-sha2-512",
                "pbkdf2-hmac-sha2-512",
            ),
            ("agree-key", "mlkem1024-p384", "mlkem1024-p384"),
            (
                "encrypt-to-public-key",
                "hpke-mlkem1024-p384",
                "hpke-mlkem1024-p384",
            ),
            (
                "sign-data",
                "mldsa87-ecdsa-p384-sha512",
                "mldsa87-ecdsa-p384-sha512",
            ),
            (
                "generate-random",
                "hmac-drbg-sha2-512",
                "hmac-drbg-sha2-512",
            ),
        ] {
            for (args, want) in [
                (vec!["recommend", intent, "--json"], want),
                (vec!["recommend", intent, "--post-quantum", "--json"], pq),
            ] {
                let out = ic_json::parse(&run(&args).unwrap()).unwrap();
                assert_eq!(
                    out.get("recommended").unwrap().as_str(),
                    Some(want),
                    "{args:?}"
                );
                assert_eq!(out.get("preference").unwrap().as_str(), Some("cnsa-2.0"));
            }
        }
        let out = run(&["recommend", "agree-key", "--compat"]).unwrap();
        assert!(out.contains("use: x25519"), "{out}");
    }

    /// `ic recommend encrypt-to-public-key` under each flag: HPKE with
    /// MLKEM1024-P384 by default and with --post-quantum or --aes-hardware;
    /// the DHKEM suite on X25519 with --compat, flagged; nothing under
    /// --fips, with what to build instead; nothing with either half of the
    /// hybrid excluded, never HPKE with ML-KEM-1024 alone. The profile
    /// chooses it too.
    #[test]
    fn recommend_encrypt_to_public_key_under_each_flag() {
        let json = |flags: &[&str]| {
            let mut args = vec!["recommend", "encrypt-to-public-key"];
            args.extend_from_slice(flags);
            args.push("--json");
            ic_json::parse(&run(&args).unwrap()).unwrap()
        };
        let s = |j: &Json, k: &str| j.get(k).and_then(|v| v.as_str()).map(str::to_string);
        for flags in [
            &[][..],
            &["--post-quantum"],
            &["--aes-hardware"],
            &["--compat", "--post-quantum"],
        ] {
            let j = json(flags);
            assert_eq!(s(&j, "status").as_deref(), Some("ok"), "{flags:?}");
            assert_eq!(
                s(&j, "recommended").as_deref(),
                Some("hpke-mlkem1024-p384"),
                "{flags:?}"
            );
            assert_eq!(s(&j, "alternative").as_deref(), Some("hpke-x-wing"));
            assert_eq!(j.get("quantumSafe"), Some(&Json::Bool(true)));
            assert!(s(&j, "rustPath").is_some_and(|p| p.contains("ic_hpke::pq")));
        }
        // The constraints, and the alternatives passed over.
        let out = run(&["recommend", "encrypt-to-public-key", "--json"]).unwrap();
        for id in [
            "sha3-combiner-under-cnsa-2.0",
            "hpke-fresh-encapsulation",
            "hpke-x25519-sha256",
            "hpke-ml-kem-1024",
            "mlkem1024-p384",
        ] {
            assert!(out.contains(&format!("\"{id}\"")), "{id}: {out}");
        }

        let j = json(&["--compat"]);
        assert_eq!(s(&j, "recommended").as_deref(), Some("hpke-x25519-sha256"));
        assert_eq!(j.get("quantumSafe"), Some(&Json::Bool(false)));
        assert!(s(&j, "rationale").is_some_and(|r| r.starts_with("Not quantum-safe.")));

        for flags in [
            &["--fips"][..],
            &["--fips", "--post-quantum"],
            &["--fips", "--compat"],
        ] {
            let j = json(flags);
            assert_eq!(s(&j, "status").as_deref(), Some("impossible"), "{flags:?}");
            let why = s(&j, "explanation").unwrap();
            assert!(
                why.starts_with("No HPKE suite is approved-mode")
                    && why.contains("agree-key --fips"),
                "{flags:?}: {why}"
            );
        }
        let out = run(&["recommend", "encrypt-to-public-key", "--fips"]).unwrap();
        assert!(out.contains("no recommendation"), "{out}");
        assert!(!out.contains("use:"), "{out}");

        for without in ["module-lwe", "ec-discrete-log"] {
            let j = json(&["--without", without]);
            assert_eq!(s(&j, "status").as_deref(), Some("impossible"), "{without}");
        }

        let out = run(&["profile", "cnsa-2.0"]).unwrap();
        assert!(
            out.contains("encrypt-to-public-key  hpke-mlkem1024-p384"),
            "{out}"
        );
    }

    #[test]
    fn recommend_without_excludes_an_assumption_family() {
        // A changed requirement, not a relaxed test: with Module-LWE excluded
        // this used to have no answer. The three-way hybrid keeps FrodoKEM, on
        // plain LWE, and P-384; with plain LWE excluded as well nothing
        // post-quantum is left.
        let out = run(&[
            "recommend",
            "agree-key",
            "--post-quantum",
            "--without",
            "module-lwe",
        ])
        .unwrap();
        assert!(
            out.contains("use: mlkem1024-frodokem1344-ecdh-p384"),
            "{out}"
        );
        let out = run(&[
            "recommend",
            "agree-key",
            "--post-quantum",
            "--without",
            "module-lwe",
            "--without",
            "lwe",
        ])
        .unwrap();
        assert!(out.contains("no recommendation"), "{out}");
        assert!(!out.contains("use:"), "{out}");

        // Repeatable; hash-based signatures remain, and the lattice scheme it
        // passed over is named with the assumption.
        let out = run(&[
            "recommend",
            "sign-data",
            "--post-quantum",
            "--without",
            "module-lwe",
            "--without",
            "module-sis",
            "--json",
        ])
        .unwrap();
        let parsed = ic_json::parse(&out).unwrap();
        assert!(parsed
            .get("recommended")
            .and_then(|v| v.as_str())
            .is_some_and(|id| id.starts_with("slh-dsa")));
        assert!(
            out.contains("module-lwe") || out.contains("module-sis"),
            "{out}"
        );

        // An unknown id is an error that lists the valid ones.
        let err = run(&["recommend", "agree-key", "--without", "lattices"]).unwrap_err();
        assert!(err.contains("unknown assumption 'lattices'"), "{err}");
        assert!(
            err.contains("module-lwe") && err.contains("ec-discrete-log"),
            "{err}"
        );
    }

    #[test]
    fn ontology_list_filters() {
        let all = run(&["ontology", "list"]).unwrap();
        assert!(all.contains("aes-256-gcm"));
        assert!(
            all.contains("sha-1"),
            "the registry lists broken algorithms too"
        );

        let approved = run(&["ontology", "list", "--class", "aead", "--fips"]).unwrap();
        assert!(approved.contains("aes-256-gcm"));
        assert!(!approved.contains("chacha20-poly1305"));

        assert!(run(&["ontology", "list", "--class", "bogus"]).is_err());
    }

    #[test]
    fn ontology_assumptions_name_what_a_break_affects() {
        let out = run(&["ontology", "assumptions"]).unwrap();
        assert!(out.contains("module-lwe"));
        assert!(out.contains("Unconditional (no hardness assumption): poly1305"));

        let one = run(&["ontology", "assumptions", "module-lwe", "--json"]).unwrap();
        let parsed = ic_json::parse(&one).unwrap();
        let list = parsed.get("assumptions").unwrap().as_array().unwrap();
        assert_eq!(list.len(), 1);
        let hit: Vec<&str> = list[0]
            .get("affected")
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(hit.contains(&"ml-kem-768") && hit.contains(&"ml-dsa-65"));
        assert!(!hit.contains(&"slh-dsa"));
        // the result of 2026-11-30, dated, sourced, and not reaching FIPS 203's sets
        let findings = list[0].get("findings").unwrap().as_array().unwrap();
        assert!(findings.iter().any(|f| {
            f.get("date").and_then(|d| d.as_str()) == Some("2026-11-30")
                && f.get("reaches_implemented_parameters") == Some(&ic_json::Json::Bool(false))
        }));

        // show carries the same answer for one entry
        let show = run(&["ontology", "show", "pkcs8-pbes2", "--json"]).unwrap();
        let rests = ic_json::parse(&show).unwrap();
        let rests: Vec<&str> = rests
            .get("restsOn")
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        // Every hardness assumption implies one-way functions, listed last.
        assert_eq!(rests, ["aes", "sha-2", "one-way-functions"]);

        assert!(run(&["ontology", "assumptions", "eth"]).is_err());
    }

    /// A request for HQC, FrodoKEM, Falcon or Classic McEliece by name is
    /// answered with its status and the assumption it rests on, and
    /// `--without` accepts the new assumption ids. Excluding the lattices
    /// still leaves post-quantum key agreement with no answer: a planned KEM
    /// is not one, and nor is any FrodoKEM set, each implemented but only
    /// for a hybrid.
    #[test]
    fn unbuilt_post_quantum_schemes_are_shown_and_not_recommended() {
        let built = "available";
        for (name, id, status, assumption) in [
            // Each also rests on one-way-functions, which every hardness
            // assumption implies.
            (
                "hqc",
                "hqc",
                "planned",
                &["qc-syndrome-decoding", "one-way-functions"][..],
            ),
            // Built on SHAKE (and AES), so Keccak (and AES) through its edges.
            // The aliases of the old planned entry now name built sets.
            (
                "frodokem-976",
                "frodokem-976-shake",
                built,
                &["keccak", "lwe", "one-way-functions"],
            ),
            (
                "frodokem-640-aes",
                "frodokem-640-aes",
                built,
                &["aes", "keccak", "lwe", "one-way-functions"],
            ),
            (
                "efrodokem",
                "efrodokem-1344-shake",
                built,
                &["keccak", "lwe", "one-way-functions"],
            ),
            (
                "frodokem",
                "frodokem-1344-shake",
                built,
                &["keccak", "lwe", "one-way-functions"],
            ),
            (
                "frodokem-1344",
                "frodokem-1344-shake",
                built,
                &["keccak", "lwe", "one-way-functions"],
            ),
            (
                "frodokem-1344-aes",
                "frodokem-1344-aes",
                built,
                &["aes", "keccak", "lwe", "one-way-functions"],
            ),
            (
                "falcon",
                "fn-dsa",
                "planned",
                &["ntru", "one-way-functions"],
            ),
            (
                "classic-mceliece",
                "classic-mceliece",
                "excluded",
                &["goppa-decoding", "one-way-functions"],
            ),
        ] {
            let out = run(&["ontology", "show", name, "--json"]).unwrap();
            let parsed = ic_json::parse(&out).unwrap();
            assert_eq!(
                parsed.get("id").and_then(|v| v.as_str()),
                Some(id),
                "{name}"
            );
            assert_eq!(
                parsed.get("implementationStatus").and_then(|v| v.as_str()),
                Some(status),
                "{name}: {out}"
            );
            let rests: Vec<&str> = parsed
                .get("restsOn")
                .unwrap()
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|v| v.as_str())
                .collect();
            assert_eq!(rests, assumption, "{name}");
        }

        let out = run(&[
            "recommend",
            "agree-key",
            "--post-quantum",
            "--without",
            "module-lwe",
            "--without",
            "ntru",
            "--without",
            "lwe",
            "--json",
        ])
        .unwrap();
        let parsed = ic_json::parse(&out).unwrap();
        assert_eq!(
            parsed.get("status").and_then(|v| v.as_str()),
            Some("impossible"),
            "{out}"
        );
        for id in [
            "hqc",
            "frodokem",
            "frodokem-640-shake",
            "frodokem-640-aes",
            "frodokem-976-shake",
            "frodokem-976-aes",
            "frodokem-1344-shake",
            "frodokem-1344-aes",
            "efrodokem-640-shake",
            "efrodokem-640-aes",
            "efrodokem-976-shake",
            "efrodokem-976-aes",
            "efrodokem-1344-shake",
            "efrodokem-1344-aes",
            "classic-mceliece",
        ] {
            assert!(!out.contains(&format!("\"{id}\"")), "{id}: {out}");
        }

        // With only Module-LWE excluded, FrodoKEM-1344 is never the answer on
        // its own: the hybrid that carries it is (a changed requirement; this
        // was "impossible" before the hybrid existed).
        for extra in [None, Some("--compat")] {
            let mut args = std::vec![
                "recommend",
                "agree-key",
                "--post-quantum",
                "--without",
                "module-lwe",
                "--json",
            ];
            args.extend(extra);
            let out = run(&args).unwrap();
            let parsed = ic_json::parse(&out).unwrap();
            assert_eq!(
                parsed.get("recommended").and_then(|v| v.as_str()),
                Some("mlkem1024-frodokem1344-ecdh-p384"),
                "{extra:?}: {out}"
            );
            assert!(!out.contains("\"frodokem-1344"), "{extra:?}: {out}");
        }
    }

    /// `--without one-way-functions` asks what is left with no hardness
    /// assumption at all. Under the default ranking no intent has an answer,
    /// and no answer names a computational primitive or the experimental
    /// information-theoretic entries; under `--compat` a message is
    /// authenticated with Poly1305, which rests on nothing. The assumption
    /// lists what implies it, and everything but the unconditional entries
    /// rests on it.
    #[test]
    fn without_one_way_functions_nothing_computational_is_recommended() {
        for intent in ic_ontology::select::Intent::ALL {
            let out = run(&[
                "recommend",
                intent.id(),
                "--without",
                "one-way-functions",
                "--json",
            ])
            .unwrap();
            let parsed = ic_json::parse(&out).unwrap();
            assert_eq!(
                parsed.get("status").and_then(|v| v.as_str()),
                Some("impossible"),
                "{}: {out}",
                intent.id()
            );
            for id in ["one-time-pad", "wegman-carter-mac"] {
                assert!(!out.contains(&format!("\"{id}\"")), "{id}: {out}");
            }
        }
        let out = run(&[
            "recommend",
            "authenticate-message",
            "--compat",
            "--without",
            "one-way-functions",
            "--json",
        ])
        .unwrap();
        let parsed = ic_json::parse(&out).unwrap();
        assert_eq!(
            parsed.get("recommended").and_then(|v| v.as_str()),
            Some("poly1305"),
            "{out}"
        );

        let out = run(&["ontology", "assumptions", "one-way-functions", "--json"]).unwrap();
        let parsed = ic_json::parse(&out).unwrap();
        let a = &parsed.get("assumptions").unwrap().as_array().unwrap()[0];
        let affected = a.get("affected").unwrap().as_array().unwrap();
        assert_eq!(
            affected.len(),
            ic_ontology::all().len() - ic_ontology::assumptions::UNCONDITIONAL.len()
        );
        assert!(a.get("implies").unwrap().as_array().unwrap().is_empty());
        let out = run(&["ontology", "assumptions", "aes", "--json"]).unwrap();
        let parsed = ic_json::parse(&out).unwrap();
        let a = &parsed.get("assumptions").unwrap().as_array().unwrap()[0];
        let implies: Vec<&str> = a
            .get("implies")
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert_eq!(implies, ["one-way-functions"]);
    }

    #[test]
    fn ontology_show_renders_constraints_and_examples() {
        let out = run(&["ontology", "show", "aes-256-gcm"]).unwrap();
        assert!(out.contains("critical"));
        assert!(out.contains("Never reuse"));
        assert!(out.contains("ic_cipher::Aes256Gcm"));

        // Aliases resolve too.
        assert!(run(&["ontology", "show", "SHA-256"])
            .unwrap()
            .contains("sha2-256"));
        assert!(run(&["ontology", "show", "nope"]).is_err());
    }

    #[test]
    fn ontology_export_produces_every_format() {
        assert!(run(&["ontology", "export", "json"])
            .unwrap()
            .starts_with('{'));
        assert!(run(&["ontology", "export", "jsonld"])
            .unwrap()
            .contains("@context"));
        assert!(run(&["ontology", "export", "turtle"])
            .unwrap()
            .starts_with("@prefix"));
        assert!(run(&["ontology", "export", "schema"])
            .unwrap()
            .contains("$schema"));
        assert!(run(&["ontology", "export", "markdown"])
            .unwrap()
            .contains('|'));
        assert!(run(&["ontology", "export", "yaml"]).is_err());
    }

    /// The schema the ontology publishes must accept the JSON it publishes.
    ///
    /// Not a tautology: the two are generated by different functions, and for a
    /// while they disagreed. `ImplStatus::Experimental` was added, the schema's
    /// `implementationStatus` enum was a string literal nobody updated, and the
    /// published schema rejected the four entries carrying that status -- the
    /// unverified ones, which are precisely the entries a consumer validating
    /// against the schema most needs to see.
    ///
    /// The validator below covers only the keywords this schema uses. It
    /// *reports* any keyword it does not recognise rather than passing over it,
    /// because a validator that silently skips the interesting construct is the
    /// same failure in a new place.
    #[test]
    fn the_published_schema_accepts_the_published_json() {
        use std::collections::BTreeMap;

        let schema = ic_json::parse(&run(&["ontology", "export", "schema"]).unwrap()).unwrap();
        let data = ic_json::parse(&run(&["ontology", "export", "json"]).unwrap()).unwrap();

        let defs: &BTreeMap<String, Json> = match schema.get("$defs") {
            Some(Json::Object(m)) => m,
            _ => panic!("the schema has no $defs"),
        };

        // Counted so the assertions at the end can tell "everything passed"
        // apart from "nothing was looked at".
        struct Check<'a> {
            defs: &'a BTreeMap<String, Json>,
            errors: Vec<String>,
            unknown: Vec<String>,
            enums_checked: usize,
            values_checked: usize,
            patterns_checked: usize,
            bounds_checked: usize,
        }

        impl Check<'_> {
            fn visit(&mut self, node: &Json, value: &Json, path: &str) {
                // Free function rather than a method: resolving borrows the
                // `$defs` map, and a method would hold a borrow of `self` for
                // as long as the resolved node lives.
                fn resolve<'b>(defs: &'b BTreeMap<String, Json>, node: &'b Json) -> &'b Json {
                    match node.get("$ref").and_then(Json::as_str) {
                        Some(r) => {
                            let name = r.strip_prefix("#/$defs/").expect("unsupported $ref form");
                            defs.get(name).expect("dangling $ref")
                        }
                        None => node,
                    }
                }
                let node = resolve(self.defs, node);
                let Json::Object(keywords) = node else {
                    self.errors
                        .push(format!("{path}: schema node is not an object"));
                    return;
                };
                self.values_checked += 1;

                for key in keywords.keys() {
                    const KNOWN: &[&str] = &[
                        "type",
                        "properties",
                        "required",
                        "items",
                        "enum",
                        "minItems",
                        "$ref",
                        "$schema",
                        "$id",
                        "title",
                        "description",
                        "additionalProperties",
                        "pattern",
                        "minimum",
                        "format",
                        // Where the subschemas live, not a constraint on the
                        // instance; `$ref` above is what consumes it.
                        "$defs",
                    ];
                    if !KNOWN.contains(&key.as_str()) && !self.unknown.contains(key) {
                        self.unknown.push(key.clone());
                    }
                }

                if let Some(t) = node.get("type").and_then(Json::as_str) {
                    let ok = match t {
                        "object" => matches!(value, Json::Object(_)),
                        "array" => matches!(value, Json::Array(_)),
                        "string" => matches!(value, Json::String(_)),
                        "boolean" => matches!(value, Json::Bool(_)),
                        // This parser holds every number as f64; "integer"
                        // means the value must have no fractional part.
                        "integer" => matches!(value, Json::Number(n) if n.fract() == 0.0),
                        "number" => matches!(value, Json::Number(_)),
                        other => {
                            self.errors
                                .push(format!("{path}: unsupported type {other:?}"));
                            return;
                        }
                    };
                    if !ok {
                        self.errors
                            .push(format!("{path}: value does not match type {t:?}"));
                        return;
                    }
                }

                if let Some(pattern) = node.get("pattern").and_then(Json::as_str) {
                    self.patterns_checked += 1;
                    let text = value.as_str().unwrap_or_default();
                    if !matches_pattern(pattern, text) {
                        self.errors
                            .push(format!("{path}: {text:?} does not match /{pattern}/"));
                    }
                }

                if let Some(min) = node.get("minimum").and_then(Json::as_i64) {
                    self.bounds_checked += 1;
                    if let Json::Number(n) = value {
                        if *n < min as f64 {
                            self.errors
                                .push(format!("{path}: {n} is below minimum {min}"));
                        }
                    }
                }

                if let Some(fmt) = node.get("format").and_then(Json::as_str) {
                    let text = value.as_str().unwrap_or_default();
                    match fmt {
                        // Enough to catch a relative reference or empty string
                        // where an absolute IRI was promised, which is what a
                        // consumer resolving the vocabulary would trip over.
                        "uri" => {
                            let absolute = text.split_once(':').is_some_and(|(scheme, rest)| {
                                !scheme.is_empty()
                                    && scheme
                                        .chars()
                                        .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
                                    && scheme
                                        .chars()
                                        .next()
                                        .is_some_and(|c| c.is_ascii_alphabetic())
                                    && !rest.is_empty()
                            });
                            if !absolute {
                                self.errors
                                    .push(format!("{path}: {text:?} is not an absolute URI"));
                            }
                        }
                        other => self
                            .errors
                            .push(format!("{path}: unsupported format {other:?}")),
                    }
                }

                if let Some(Json::Array(allowed)) = node.get("enum") {
                    self.enums_checked += 1;
                    if !allowed.iter().any(|a| a == value) {
                        let names: Vec<&str> = allowed.iter().filter_map(Json::as_str).collect();
                        let got = value.as_str().unwrap_or("<non-string>");
                        self.errors
                            .push(format!("{path}: {got:?} is not one of {names:?}"));
                    }
                }

                if let Json::Object(fields) = value {
                    if let Some(Json::Array(required)) = node.get("required") {
                        for name in required.iter().filter_map(Json::as_str) {
                            if !fields.contains_key(name) {
                                self.errors
                                    .push(format!("{path}: missing required {name:?}"));
                            }
                        }
                    }
                    if let Some(Json::Object(props)) = node.get("properties") {
                        for (name, sub) in props {
                            if let Some(v) = fields.get(name) {
                                self.visit(sub, v, &format!("{path}.{name}"));
                            }
                        }
                    }
                }

                if let Json::Array(items) = value {
                    if let Some(min) = node.get("minItems").and_then(Json::as_i64) {
                        if (items.len() as i64) < min {
                            self.errors
                                .push(format!("{path}: {} items, minimum {min}", items.len()));
                        }
                    }
                    if let Some(item) = node.get("items") {
                        for (i, v) in items.iter().enumerate() {
                            self.visit(item, v, &format!("{path}[{i}]"));
                        }
                    }
                }
            }
        }

        /// Just enough regular expression for the one pattern this schema
        /// uses: anchors, character classes with ranges, and `*`.
        ///
        /// Anything outside that grammar panics rather than returning `false`,
        /// so a future pattern gets a loud failure instead of a silent pass.
        fn matches_pattern(pattern: &str, text: &str) -> bool {
            let pattern = pattern
                .strip_prefix('^')
                .and_then(|p| p.strip_suffix('$'))
                .expect("only fully anchored patterns are supported");

            // Parse into (class, repeated) terms.
            let mut terms: Vec<(Vec<(char, char)>, bool)> = Vec::new();
            let mut chars = pattern.chars().peekable();
            while let Some(c) = chars.next() {
                let class = if c == '[' {
                    // The body is collected before it is parsed, because `-`
                    // is a range only between two members: in `[a-z0-9._-]` the
                    // last one is a literal hyphen, and deciding that needs to
                    // see what follows it.
                    let mut body = Vec::new();
                    loop {
                        let ch = chars.next().expect("unterminated character class");
                        if ch == ']' {
                            break;
                        }
                        assert!(ch != '^', "negated classes are not supported");
                        assert!(ch != '\\', "escapes in classes are not supported");
                        body.push(ch);
                    }
                    let mut ranges = Vec::new();
                    let mut i = 0;
                    while i < body.len() {
                        if i + 2 < body.len() && body[i + 1] == '-' {
                            ranges.push((body[i], body[i + 2]));
                            i += 3;
                        } else {
                            ranges.push((body[i], body[i]));
                            i += 1;
                        }
                    }
                    ranges
                } else {
                    assert!(
                        !"()|+?{}\\.".contains(c),
                        "pattern uses unsupported syntax: {c:?}"
                    );
                    vec![(c, c)]
                };
                let repeated = chars.peek() == Some(&'*');
                if repeated {
                    chars.next();
                }
                terms.push((class, repeated));
            }

            fn matches(terms: &[(Vec<(char, char)>, bool)], text: &[char]) -> bool {
                let Some(((class, repeated), rest)) = terms.split_first() else {
                    return text.is_empty();
                };
                let hit = |c: char| class.iter().any(|(lo, hi)| c >= *lo && c <= *hi);
                if *repeated {
                    // Backtracking: try every prefix this term could consume.
                    let mut taken = 0;
                    loop {
                        if matches(rest, &text[taken..]) {
                            return true;
                        }
                        if taken < text.len() && hit(text[taken]) {
                            taken += 1;
                        } else {
                            return false;
                        }
                    }
                } else {
                    !text.is_empty() && hit(text[0]) && matches(rest, &text[1..])
                }
            }

            matches(&terms, &text.chars().collect::<Vec<_>>())
        }

        // The matcher is small enough to be wrong quietly, so it is pinned to
        // cases with known answers before anything is validated with it.
        assert!(matches_pattern("^[a-z0-9][a-z0-9._-]*$", "aes-256-gcm"));
        assert!(matches_pattern("^[a-z0-9][a-z0-9._-]*$", "a"));
        assert!(!matches_pattern("^[a-z0-9][a-z0-9._-]*$", ""));
        assert!(!matches_pattern("^[a-z0-9][a-z0-9._-]*$", "-leading"));
        assert!(!matches_pattern("^[a-z0-9][a-z0-9._-]*$", "Upper"));
        assert!(!matches_pattern("^[a-z0-9][a-z0-9._-]*$", "has space"));

        let mut check = Check {
            defs,
            errors: Vec::new(),
            unknown: Vec::new(),
            enums_checked: 0,
            values_checked: 0,
            patterns_checked: 0,
            bounds_checked: 0,
        };
        check.visit(&schema, &data, "$");

        assert!(
            check.errors.is_empty(),
            "the published schema rejects the published JSON:\n  {}",
            check.errors.join("\n  ")
        );
        assert!(
            check.unknown.is_empty(),
            "the schema uses keywords this validator ignores, so it proved less \
             than it appears to: {:?}",
            check.unknown
        );

        // Floors. Without these the test passes just as happily against an
        // empty registry or a schema that constrains nothing, which is the
        // failure it exists to catch.
        assert!(
            check.values_checked > 500,
            "only {} values validated; the walk did not reach the entries",
            check.values_checked
        );
        assert!(
            check.enums_checked > 200,
            "only {} enum values checked; the stale-enum case is what this is for",
            check.enums_checked
        );
        assert!(
            check.patterns_checked > 50,
            "only {} identifiers matched against the id pattern",
            check.patterns_checked
        );
        assert!(
            check.bounds_checked > 50,
            "only {} numeric bounds checked",
            check.bounds_checked
        );
    }

    #[test]
    fn exported_json_parses() {
        let text = run(&["ontology", "export", "json"]).unwrap();
        let parsed = ic_json::parse(&text).unwrap();
        match parsed.get("algorithms").unwrap() {
            Json::Array(items) => assert_eq!(items.len(), ic_ontology::all().len()),
            _ => panic!("expected an array"),
        }
    }

    #[test]
    fn selftest_reports_results() {
        let out = run(&["selftest"]).unwrap();
        assert!(out.contains("PASS sha2-256"));
        assert!(out.contains("0 failed"));
        assert!(out.contains("integrity check passed"));

        let one = run(&["selftest", "aes-256-gcm", "--json"]).unwrap();
        assert!(ic_json::parse(&one)
            .unwrap()
            .get("passed")
            .unwrap()
            .as_bool()
            .unwrap());
    }

    #[test]
    fn capabilities_is_honest_in_both_shapes() {
        let human = run(&["capabilities"]).unwrap();
        assert!(human.contains("[ ] fips-validated"));
        assert!(human.contains("[x] zero-dependencies"));
        assert!(human.contains("NOT been submitted"));

        let machine = run(&["capabilities", "--json"]).unwrap();
        assert!(ic_json::parse(&machine).is_ok());
    }

    #[test]
    fn errors_command_lists_the_vocabulary() {
        let out = run(&["ontology", "errors"]).unwrap();
        assert!(out.contains("authentication-failed"));
        assert!(out.contains("→"));
    }

    #[test]
    fn seal_requires_its_arguments() {
        assert!(run(&["seal"]).is_err());
        assert!(run(&["seal", "aes-256-gcm"]).is_err());
        assert!(run(&["seal", "aes-256-gcm", "not-hex", "00"]).is_err());
    }

    #[test]
    fn random_produces_the_requested_length() {
        let out = run(&["random", "16"]).unwrap();
        assert_eq!(out.len(), 32);
        assert!(run(&["random", "abc"]).is_err());
        assert!(run(&["random"]).is_err());

        // `rand` is the same command, with openssl's two encodings.
        assert_eq!(run(&["rand", "16"]).unwrap().len(), 32);
        assert_eq!(run(&["rand", "16", "--hex"]).unwrap().len(), 32);
        for flag in ["--base64", "-base64"] {
            let text = run(&["rand", "16", flag]).unwrap();
            assert_eq!(text.len(), 24, "{flag}");
            assert!(text.ends_with("=="), "{flag}: {text}");
        }
        assert!(run(&["rand", "16", "--hex", "--base64"]).is_err());
        assert!(run(&["rand", "0"]).is_err());
        assert!(run(&["rand", "1025"]).is_err());

        // JSON names the encoding and carries the value under that name.
        let json = ic_json::parse(&run(&["rand", "8", "--base64", "--json"]).unwrap()).unwrap();
        assert_eq!(
            json.get("encoding").and_then(|v| v.as_str()),
            Some("base64")
        );
        assert_eq!(
            json.get("base64").and_then(|v| v.as_str()).map(str::len),
            Some(12)
        );
        assert!(json.get("hex").is_none());
        let json = ic_json::parse(&run(&["rand", "8", "--json"]).unwrap()).unwrap();
        assert_eq!(
            json.get("hex").and_then(|v| v.as_str()).map(str::len),
            Some(16)
        );
    }

    /// Every flag read with `opt` must be listed as value-taking.
    ///
    /// Reads this file's own source, because the failure it prevents is one of
    /// omission: the code compiles, the flag works, and only the positional
    /// parsing quietly goes wrong. That is exactly what happened when
    /// `--iterations` was added, and `--iterations 60000` reported "unknown
    /// target '60000'".
    #[test]
    fn every_valued_flag_is_declared() {
        let source = include_str!("main.rs");
        let mut found: Vec<&str> = Vec::new();
        for needle in ["opt(args, \"", "opts(args, \""] {
            let mut rest = source;
            while let Some(at) = rest.find(needle) {
                rest = &rest[at + needle.len()..];
                if let Some(end) = rest.find('"') {
                    let flag = &rest[..end];
                    if flag.starts_with("--") && !found.contains(&flag) {
                        found.push(flag);
                    }
                }
            }
        }
        assert!(
            found.len() >= 5,
            "the scan found only {} flags, which suggests it stopped matching: {found:?}",
            found.len()
        );
        for flag in &found {
            assert!(
                VALUED_FLAGS.contains(flag),
                "{flag} takes a value but is not in VALUED_FLAGS, so its value will be parsed as a positional argument"
            );
        }
        // And nothing declared that is never read, which would be dead config.
        for flag in VALUED_FLAGS {
            assert!(
                found.contains(flag),
                "{flag} is declared value-taking but nothing reads it"
            );
        }
    }

    #[test]
    fn option_parsing_handles_flags_and_values() {
        let args = ["ontology", "list", "--class", "aead", "--fips", "--json"];
        assert_eq!(opt(&args, "--class"), Some("aead"));
        assert_eq!(opt(&args, "--purpose"), None);
        assert!(has_flag(&args, "--fips"));
        assert!(!has_flag(&args, "--available"));
        assert_eq!(positionals(&args), vec!["ontology", "list"]);
    }

    /// A flag immediately followed by another flag must not swallow it as a
    /// value.
    #[test]
    fn a_flag_is_not_mistaken_for_an_option_value() {
        let args = ["ontology", "list", "--class", "--fips"];
        assert_eq!(opt(&args, "--class"), None);
    }

    /// The command output shown in the README and docs/ONTOLOGY.md is what
    /// the command prints.
    ///
    /// Both samples are what an agent reads to learn what to expect, and the
    /// nonce constraint in both had gone stale before this existed. Lines are
    /// wrapped for the page, so the comparison is on words, not layout.
    #[test]
    fn documented_output_is_what_the_commands_print() {
        let root = {
            let mut here = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
            while !(here.join("Cargo.toml").is_file() && here.join("crates").is_dir()) {
                assert!(here.pop(), "workspace root not found");
            }
            here
        };
        let words = |t: &str| t.split_whitespace().collect::<Vec<_>>().join(" ");
        for (doc, command) in [
            ("README.md", "ic recommend encrypt-message --fips"),
            ("docs/ONTOLOGY.md", "ic ontology show aes-256-gcm"),
        ] {
            let text = std::fs::read_to_string(root.join(doc)).unwrap();
            let start = text
                .find(&format!("$ {command}\n"))
                .unwrap_or_else(|| panic!("{doc} shows no '$ {command}'"));
            let body = &text[start..];
            let body = &body[body.find('\n').unwrap() + 1..];
            let shown = &body[..body.find("```").unwrap()];
            let args: Vec<&str> = command.split_whitespace().skip(1).collect();
            let printed = run(&args).unwrap();
            assert_eq!(
                words(shown),
                words(&printed),
                "{doc}'s sample of '{command}' is not what it prints"
            );
        }
    }
}

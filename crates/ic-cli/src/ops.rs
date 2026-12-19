//! The operations shared by the CLI and the MCP server.
//!
//! Both front ends call into this module, so `ic ontology show sha2-256`
//! and the MCP `ontology_show` tool return the same data from the same code.
//! That is deliberate: a human debugging an agent's behaviour should be able to
//! reproduce it from a shell.

use ic_core::traits::{Aead, Digest, Mac};
use ic_json::Json;
use ic_ontology::frameworks::{self, Control, Framework};
use ic_ontology::select::{
    decline_reason, recommend, Intent, NoRecommendation, Policy, Preference,
};
use ic_ontology::standards::{self, Compliance, Requirement, Standard};
use ic_ontology::{Assumption, Assumptions, Entry, ImplStatus};

/// An entry with the relations that point *at* it as well as those it declares.
///
/// The registry stores each relation once, in whichever direction helps the
/// reader: MD5 records that SHA-256 supersedes it, and SHA-256 carries no list
/// of everything it replaced. That keeps the data small and the entries
/// readable, and it means the outgoing edges alone are a half view.
///
/// `ontology show` and the `ontology_show` tool use this rather than
/// [`entry_json`]; `ontology list` does not, because the inbound half is
/// detail nobody wants seventy-five times.
pub fn entry_detail_json(e: &Entry) -> Json {
    let mut inbound = Vec::new();
    for other in ic_ontology::registry::REGISTRY {
        if other.id == e.id {
            continue;
        }
        for edge in other.edges {
            if edge.target == e.id {
                inbound.push(Json::object([
                    ("relation", Json::str(edge.relation.id())),
                    ("source", Json::str(other.id)),
                ]));
            }
        }
    }

    let Json::Object(mut fields) = entry_json(e) else {
        unreachable!("entry_json always returns an object")
    };
    fields.insert("relatedBy".to_string(), Json::Array(inbound));
    fields.insert(
        "restsOn".to_string(),
        Json::Array(
            ic_ontology::rests_on(e.id)
                .unwrap_or_default()
                .iter()
                .map(|a| Json::str(a.id()))
                .collect(),
        ),
    );
    Json::Object(fields)
}

/// The hardness assumptions, each with the entries resting on it; or, given
/// one, only that one. An unknown name is an error listing the known ones.
pub fn assumptions_json(only: Option<&str>) -> Result<Json, String> {
    use ic_ontology::Assumption;
    let pick: Vec<Assumption> = match only {
        None => Assumption::ALL.to_vec(),
        Some(id) => vec![Assumption::from_id(id).ok_or_else(|| {
            let known: Vec<&str> = Assumption::ALL.iter().map(|a| a.id()).collect();
            format!("unknown assumption '{id}'; known: {}", known.join(", "))
        })?],
    };
    let unconditional = ic_ontology::assumptions::UNCONDITIONAL;
    Ok(Json::object([
        (
            "assumptions",
            Json::Array(
                pick.iter()
                    .map(|a| {
                        Json::object([
                            ("id", Json::str(a.id())),
                            ("summary", Json::str(a.summary())),
                            // What holding it implies: one-way-functions,
                            // for every hardness assumption.
                            (
                                "implies",
                                Json::Array(
                                    a.implies().iter().map(|x| Json::str(x.id())).collect(),
                                ),
                            ),
                            (
                                "findings",
                                Json::Array(
                                    a.findings()
                                        .iter()
                                        .map(|f| {
                                            Json::object([
                                                ("date", Json::str(f.date)),
                                                ("summary", Json::str(f.summary)),
                                                (
                                                    "reaches_implemented_parameters",
                                                    Json::Bool(f.reaches_implemented_parameters),
                                                ),
                                                (
                                                    "sources",
                                                    Json::Array(
                                                        f.sources
                                                            .iter()
                                                            .map(|u| Json::str(*u))
                                                            .collect(),
                                                    ),
                                                ),
                                            ])
                                        })
                                        .collect(),
                                ),
                            ),
                            (
                                "affected",
                                Json::Array(
                                    ic_ontology::affected_by(*a)
                                        .map(|e| Json::str(e.id))
                                        .collect(),
                                ),
                            ),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "unconditional",
            Json::Array(unconditional.iter().map(|id| Json::str(*id)).collect()),
        ),
    ]))
}

/// Render an ontology entry as JSON.
pub fn entry_json(e: &Entry) -> Json {
    Json::object([
        ("id", Json::str(e.id)),
        ("name", Json::str(e.name)),
        ("summary", Json::str(e.summary)),
        ("class", Json::str(e.class.id())),
        ("family", Json::str(e.family)),
        (
            "purposes",
            Json::Array(e.purposes.iter().map(|p| Json::str(p.id())).collect()),
        ),
        (
            "aliases",
            Json::Array(e.aliases.iter().map(|a| Json::str(*a)).collect()),
        ),
        (
            "standards",
            Json::Array(e.standards.iter().map(|s| Json::str(*s)).collect()),
        ),
        (
            "strength",
            Json::object([
                ("classicalBits", Json::num(e.strength.classical)),
                ("quantumBits", Json::num(e.strength.quantum)),
            ]),
        ),
        ("fipsStatus", Json::str(e.fips.id())),
        ("implementationStatus", Json::str(e.status.id())),
        ("approvedModeUsable", Json::Bool(e.approved_mode_ok())),
        ("performance", Json::str(e.performance.id())),
        (
            "parameters",
            Json::Array(
                e.params
                    .iter()
                    .map(|p| {
                        Json::object([
                            ("name", Json::str(p.name)),
                            ("unit", Json::str(p.unit.id())),
                            ("min", Json::num(p.min as f64)),
                            ("max", Json::num(p.max as f64)),
                            ("recommended", Json::num(p.recommended as f64)),
                            ("note", Json::str(p.note)),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "constraints",
            Json::Array(
                e.constraints
                    .iter()
                    .map(|c| {
                        Json::object([
                            ("id", Json::str(c.id)),
                            ("severity", Json::str(c.severity.id())),
                            ("requirement", Json::str(c.requirement)),
                            ("consequence", Json::str(c.consequence)),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "relations",
            Json::Array(
                e.edges
                    .iter()
                    .map(|edge| {
                        Json::object([
                            ("relation", Json::str(edge.relation.id())),
                            ("target", Json::str(edge.target)),
                        ])
                    })
                    .collect(),
            ),
        ),
        ("rustPath", Json::str(e.rust_path)),
        ("example", Json::str(e.example)),
        ("notes", Json::str(e.notes)),
    ])
}

/// Build a query from optional string filters and run it.
pub fn list(
    class: Option<&str>,
    purpose: Option<&str>,
    fips_only: bool,
    available_only: bool,
) -> Result<Vec<&'static Entry>, String> {
    let mut q = ic_ontology::Query::new();
    if let Some(c) = class {
        let parsed = ic_ontology::Class::from_id(c)
            .ok_or_else(|| format!("unknown class '{c}'; try one of {}", class_list()))?;
        q = q.class(parsed);
    }
    if let Some(p) = purpose {
        let parsed = ic_ontology::Purpose::from_id(p)
            .ok_or_else(|| format!("unknown purpose '{p}'; try one of {}", purpose_list()))?;
        q = q.purpose(parsed);
    }
    if fips_only {
        q = q.fips_approved_only();
    }
    if available_only {
        q = q.available_only();
    }
    Ok(q.run().collect())
}

/// The class vocabulary, comma-separated.
pub fn class_list() -> String {
    ic_ontology::Class::ALL
        .iter()
        .map(|c| c.id())
        .collect::<Vec<_>>()
        .join(", ")
}

/// The purpose vocabulary, comma-separated.
pub fn purpose_list() -> String {
    ic_ontology::Purpose::ALL
        .iter()
        .map(|p| p.id())
        .collect::<Vec<_>>()
        .join(", ")
}

/// The intent vocabulary, comma-separated.
pub fn intent_list() -> String {
    Intent::ALL
        .iter()
        .map(|i| i.id())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Produce a recommendation as JSON, including the honest failure cases.
///
/// The ranking is CNSA 2.0 first unless `compat` asks for the rankings before
/// it ([`Preference::Compat`]); the output names which in `preference`.
pub fn recommend_json(
    intent: &str,
    fips: bool,
    post_quantum: bool,
    aes_hardware: bool,
    compat: bool,
    without: &[&str],
) -> Result<Json, String> {
    let parsed = Intent::from_id(intent)
        .ok_or_else(|| format!("unknown intent '{intent}'; try one of {}", intent_list()))?;

    // `--aes-hardware` forces the assumption on; otherwise it is detected, so
    // the recommendation reflects the machine the command is running on.
    let mut excluded = Assumptions::EMPTY;
    for id in without {
        let a = Assumption::from_id(id).ok_or_else(|| {
            format!(
                "unknown assumption '{id}'; try one of {}",
                Assumption::ALL
                    .iter()
                    .map(|a| a.id())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        })?;
        excluded = excluded.with(a);
    }
    let policy = Policy {
        require_fips: fips,
        min_classical_bits: 128,
        min_quantum_bits: if post_quantum { 128 } else { 0 },
        aes_hardware: aes_hardware || ic_ontology::runtime::backend().fast_bulk_symmetric(),
        excluded,
        prefer: if compat {
            Preference::Compat
        } else {
            Preference::Cnsa2
        },
    };
    let preference = Json::str(policy.prefer.id());

    match recommend(parsed, policy) {
        Ok(r) => Ok(Json::object([
            ("intent", Json::str(r.intent.id())),
            ("status", Json::str("ok")),
            ("preference", preference),
            ("recommended", Json::str(r.primary.id)),
            // False for a classical answer: under a FIPS policy the CNSA 2.0
            // ranking answers key agreement and signing with P-384, flagged,
            // because neither hybrid is approved-mode.
            ("quantumSafe", Json::Bool(r.quantum_safe())),
            // The answer's strength under this policy: for a hybrid whose
            // exclusions removed a component, what the rest give, which can
            // be below the entry's rating (`ic ontology show`).
            ("classicalBits", Json::num(r.strength.classical)),
            ("quantumBits", Json::num(r.strength.quantum)),
            ("rustPath", Json::str(r.primary.rust_path)),
            ("example", Json::str(r.primary.example)),
            ("rationale", Json::str(r.rationale)),
            (
                "alternative",
                match r.alternative {
                    Some(a) => Json::str(a.id),
                    None => Json::Null,
                },
            ),
            (
                "rejected",
                Json::Array(
                    r.rejected()
                        .map(|x| {
                            Json::object([("id", Json::str(x.id)), ("reason", Json::str(x.reason))])
                        })
                        .collect(),
                ),
            ),
            (
                "mustObserve",
                Json::Array(
                    r.must_observe
                        .iter()
                        .map(|c| {
                            Json::object([
                                ("id", Json::str(c.id)),
                                ("severity", Json::str(c.severity.id())),
                                ("requirement", Json::str(c.requirement)),
                                ("consequence", Json::str(c.consequence)),
                            ])
                        })
                        .collect(),
                ),
            ),
        ])),
        Err(NoRecommendation::KnownButUnavailable { id }) => {
            let e = ic_ontology::get(id);
            Ok(Json::object([
                ("intent", Json::str(parsed.id())),
                ("status", Json::str("unavailable")),
                ("preference", preference),
                ("recommended", Json::Null),
                ("correctAnswer", Json::str(id)),
                (
                    "explanation",
                    Json::str(format!(
                        "{id} satisfies this request, but it is not implemented in this build. Do \
                         not substitute a different algorithm to work around this."
                    )),
                ),
                ("notes", Json::str(e.map(|e| e.notes).unwrap_or_default())),
            ]))
        }
        Err(NoRecommendation::NothingSatisfiesPolicy) => Ok(Json::object([
            ("intent", Json::str(parsed.id())),
            ("status", Json::str("impossible")),
            ("preference", preference),
            ("recommended", Json::Null),
            (
                "explanation",
                Json::str(if let Some(why) = decline_reason(parsed, policy) {
                    why
                } else if excluded.is_empty() {
                    "No algorithm in the ontology satisfies this combination of intent and policy."
                } else {
                    "No algorithm in the ontology satisfies this combination of intent and \
                         policy once everything resting on the excluded assumptions is left out. \
                         Nothing is substituted: the excluded assumptions rule out every candidate."
                }),
            ),
        ])),
    }
}

/// Run self-tests and render the report as JSON.
pub fn selftest_json(only: Option<&str>) -> Result<Json, String> {
    if let Some(id) = only {
        let ok = ic_fips::selftest::run_self_test(id)
            .map(|_| true)
            .map_err(|e| format!("{id}: {e}"))?;
        return Ok(Json::object([
            ("algorithm", Json::str(id)),
            ("passed", Json::Bool(ok)),
        ]));
    }

    let report = ic_fips::run_all_self_tests();
    Ok(Json::object([
        ("passed", Json::num(report.passed as f64)),
        ("failed", Json::num(report.failed as f64)),
        ("skipped", Json::num(report.skipped as f64)),
        ("allPassed", Json::Bool(report.all_passed())),
        (
            "outcomes",
            Json::Array(
                report
                    .outcomes
                    .iter()
                    .map(|o| {
                        Json::object([
                            ("algorithm", Json::str(o.algorithm)),
                            ("passed", Json::Bool(o.passed)),
                            ("skipped", Json::Bool(o.skipped)),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "integrityCheck",
            Json::Bool(ic_fips::selftest::integrity_check().is_ok()),
        ),
    ]))
}

/// Describe this build: backend, capabilities, and validation status.
pub fn capabilities_json() -> Json {
    Json::object([
        ("version", Json::str(ironcrypto::VERSION)),
        ("ontologyVersion", Json::str(ic_ontology::ONTOLOGY_VERSION)),
        ("backend", Json::str(ic_ontology::runtime::backend().id())),
        (
            "fastBulkSymmetric",
            Json::Bool(ic_ontology::runtime::backend().fast_bulk_symmetric()),
        ),
        ("moduleState", Json::str(ic_fips::state().id())),
        (
            "validationStatement",
            Json::str(ic_fips::VALIDATION_STATEMENT),
        ),
        (
            "capabilities",
            Json::Array(
                ic_ontology::runtime::capabilities()
                    .map(|c| {
                        Json::object([
                            ("id", Json::str(c.id)),
                            ("present", Json::Bool(c.present)),
                            ("note", Json::str(c.note)),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "algorithmCounts",
            Json::object([
                ("total", Json::num(ic_ontology::all().len() as f64)),
                (
                    "available",
                    Json::num(
                        ic_ontology::all()
                            .iter()
                            .filter(|e| e.status == ImplStatus::Available)
                            .count() as f64,
                    ),
                ),
                (
                    "experimental",
                    Json::num(
                        ic_ontology::all()
                            .iter()
                            .filter(|e| e.status == ImplStatus::Experimental)
                            .count() as f64,
                    ),
                ),
                (
                    "planned",
                    Json::num(
                        ic_ontology::all()
                            .iter()
                            .filter(|e| e.status == ImplStatus::Planned)
                            .count() as f64,
                    ),
                ),
            ]),
        ),
    ])
}

/// The error catalog as JSON.
/// A profile as JSON: its members with their roles and build status, and
/// what it chooses for each intent.
pub fn profile_json(id: &str) -> Result<Json, String> {
    use ic_ontology::profile::{profile, PROFILES};
    let p = profile(id).ok_or_else(|| {
        format!(
            "unknown profile '{id}'; one of {}",
            PROFILES.iter().map(|p| p.id).collect::<Vec<_>>().join(", ")
        )
    })?;
    let intents = [
        Intent::EncryptMessage,
        Intent::HashData,
        Intent::AuthenticateMessage,
        Intent::DeriveKey,
        Intent::HashPassword,
        Intent::AgreeKey,
        Intent::EncryptToPublicKey,
        Intent::SignData,
        Intent::GenerateRandom,
    ];
    Ok(Json::object([
        ("id", Json::str(p.id)),
        ("name", Json::str(p.name)),
        ("summary", Json::str(p.summary)),
        ("source", Json::str(p.source)),
        ("exclusions", Json::str(p.exclusions)),
        (
            "members",
            Json::Array(
                p.entries()
                    .map(|(m, e)| {
                        Json::object([
                            ("id", Json::str(m.id)),
                            ("role", Json::str(m.role)),
                            ("note", Json::str(m.note)),
                            ("status", Json::str(e.status.id())),
                            ("rustPath", Json::str(e.rust_path)),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "choices",
            Json::Array(
                intents
                    .iter()
                    .map(|i| {
                        Json::object([
                            ("intent", Json::str(i.id())),
                            (
                                "algorithm",
                                match p.choose(*i) {
                                    Some(e) => Json::str(e.id),
                                    None => Json::Null,
                                },
                            ),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "validationStatement",
            Json::str(
                "Using these algorithms is not fitness for a national security system. \
                 IronCrypto is not CMVP validated and is not an NSA-approved product.",
            ),
        ),
    ]))
}

/// A profile as text.
pub fn profile_text(id: &str) -> Result<String, String> {
    let j = profile_json(id)?;
    let field = |n: &str| j.get(n).and_then(|v| v.as_str()).unwrap_or("").to_string();
    let mut out = format!(
        "{} ({})\n{}\n\nsource: {}\n\nmembers:\n",
        field("name"),
        field("id"),
        field("summary"),
        field("source")
    );
    for m in j.get("members").and_then(|m| m.as_array()).unwrap_or(&[]) {
        let f = |n: &str| m.get(n).and_then(|v| v.as_str()).unwrap_or("");
        out.push_str(&format!(
            "  {:<14} {:<10} {}\n      {}\n",
            f("id"),
            f("status"),
            f("role"),
            f("note")
        ));
    }
    out.push_str("\nchooses:\n");
    for c in j.get("choices").and_then(|c| c.as_array()).unwrap_or(&[]) {
        out.push_str(&format!(
            "  {:<22} {}\n",
            c.get("intent").and_then(|v| v.as_str()).unwrap_or(""),
            c.get("algorithm")
                .and_then(|v| v.as_str())
                .unwrap_or("(the profile names none)")
        ));
    }
    out.push_str(&format!(
        "\nnot in it: {}\n\n{}",
        field("exclusions"),
        field("validationStatement")
    ));
    Ok(out)
}

pub fn rules_json() -> Json {
    Json::Array(
        ic_ontology::RULES
            .iter()
            .map(|r| {
                Json::object([
                    ("id", Json::str(r.id)),
                    ("rule", Json::str(r.rule)),
                    ("why", Json::str(r.why)),
                    ("instead", Json::str(r.instead)),
                    ("severity", Json::str(r.severity.id())),
                ])
            })
            .collect(),
    )
}

/// The rules as text: one line each, then what to use instead.
pub fn rules_text() -> String {
    let mut out = String::new();
    for r in ic_ontology::RULES {
        out.push_str(&format!(
            "[{}] {}\n    {}\n    Instead: {}\n",
            r.severity.id(),
            r.rule,
            r.why,
            r.instead
        ));
    }
    out
}

/// The error catalog as JSON.
pub fn errors_json() -> Json {
    Json::Array(
        ic_ontology::errors::catalog()
            .map(|d| {
                Json::object([
                    ("id", Json::str(d.id)),
                    ("meaning", Json::str(d.meaning)),
                    ("recovery", Json::str(d.recovery)),
                    ("retryable", Json::Bool(d.retryable)),
                    ("callerCorrectable", Json::Bool(d.caller_correctable)),
                ])
            })
            .collect(),
    )
}

/// Hash `data` with the named digest, returning lowercase hex.
pub fn digest_hex(algorithm: &str, data: &[u8]) -> Result<String, String> {
    use ic_hash::*;
    let hex = |b: &[u8]| ic_core::codec::hex(b);
    let err = |e: ic_core::Error| e.to_string();
    Ok(match algorithm {
        "sha2-224" | "sha224" => hex(Sha224::digest(data).map_err(err)?.as_ref()),
        "sha2-256" | "sha256" => hex(Sha256::digest(data).map_err(err)?.as_ref()),
        "sha2-384" | "sha384" => hex(Sha384::digest(data).map_err(err)?.as_ref()),
        "sha2-512" | "sha512" => hex(Sha512::digest(data).map_err(err)?.as_ref()),
        "sha2-512-224" => hex(Sha512_224::digest(data).map_err(err)?.as_ref()),
        "sha2-512-256" => hex(Sha512_256::digest(data).map_err(err)?.as_ref()),
        "sha3-224" => hex(Sha3_224::digest(data).map_err(err)?.as_ref()),
        "sha3-256" => hex(Sha3_256::digest(data).map_err(err)?.as_ref()),
        "sha3-384" => hex(Sha3_384::digest(data).map_err(err)?.as_ref()),
        "sha3-512" => hex(Sha3_512::digest(data).map_err(err)?.as_ref()),
        other => {
            return Err(match ic_ontology::get(other) {
                Some(e) if e.class != ic_ontology::Class::Hash => {
                    format!("'{other}' is a {}, not a hash", e.class.id())
                }
                Some(e) => format!("'{}' is known but not available here", e.id),
                None => format!("unknown digest '{other}'; try sha2-256 or sha3-256"),
            })
        }
    })
}

/// Compute an HMAC tag, returning lowercase hex.
pub fn hmac_hex(algorithm: &str, key: &[u8], data: &[u8]) -> Result<String, String> {
    use ic_mac::*;
    Ok(match algorithm {
        "hmac-sha2-256" | "hmac-sha256" => ic_core::codec::hex(
            HmacSha256::mac(key, data)
                .map_err(|e| e.to_string())?
                .as_ref(),
        ),
        "hmac-sha2-384" | "hmac-sha384" => ic_core::codec::hex(
            HmacSha384::mac(key, data)
                .map_err(|e| e.to_string())?
                .as_ref(),
        ),
        "hmac-sha2-512" | "hmac-sha512" => ic_core::codec::hex(
            HmacSha512::mac(key, data)
                .map_err(|e| e.to_string())?
                .as_ref(),
        ),
        "hmac-sha3-256" => ic_core::codec::hex(
            HmacSha3_256::mac(key, data)
                .map_err(|e| e.to_string())?
                .as_ref(),
        ),
        "hmac-sha3-512" => ic_core::codec::hex(
            HmacSha3_512::mac(key, data)
                .map_err(|e| e.to_string())?
                .as_ref(),
        ),
        other => return Err(format!("unknown MAC '{other}'; try hmac-sha2-256")),
    })
}

/// Encrypt with an AEAD, returning `(ciphertext_hex, tag_hex)`.
pub fn seal_hex(
    algorithm: &str,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(String, String), String> {
    let mut buf = plaintext.to_vec();
    let mut tag = [0u8; 16];
    match algorithm {
        "aes-128-gcm" => ic_cipher::Aes128Gcm::new(key)
            .and_then(|c| c.seal_detached(nonce, aad, &mut buf, &mut tag)),
        "aes-192-gcm" => ic_cipher::Aes192Gcm::new(key)
            .and_then(|c| c.seal_detached(nonce, aad, &mut buf, &mut tag)),
        "aes-256-gcm" => ic_cipher::Aes256Gcm::new(key)
            .and_then(|c| c.seal_detached(nonce, aad, &mut buf, &mut tag)),
        "chacha20-poly1305" => ic_cipher::ChaCha20Poly1305::new(key)
            .and_then(|c| c.seal_detached(nonce, aad, &mut buf, &mut tag)),
        "xchacha20-poly1305" => ic_cipher::XChaCha20Poly1305::new(key)
            .and_then(|c| c.seal_detached(nonce, aad, &mut buf, &mut tag)),
        "aes-128-gcm-siv" => ic_cipher::Aes128GcmSiv::new(key)
            .and_then(|c| c.seal_detached(nonce, aad, &mut buf, &mut tag)),
        "aes-256-gcm-siv" => ic_cipher::Aes256GcmSiv::new(key)
            .and_then(|c| c.seal_detached(nonce, aad, &mut buf, &mut tag)),
        "aes-128-ccm" => ic_cipher::Aes128Ccm::new(key)
            .and_then(|c| c.seal_detached(nonce, aad, &mut buf, &mut tag)),
        "aes-192-ccm" => ic_cipher::Aes192Ccm::new(key)
            .and_then(|c| c.seal_detached(nonce, aad, &mut buf, &mut tag)),
        "aes-256-ccm" => ic_cipher::Aes256Ccm::new(key)
            .and_then(|c| c.seal_detached(nonce, aad, &mut buf, &mut tag)),
        "aes-siv-256" => ic_cipher::AesSiv256::new(key)
            .and_then(|c| c.seal_detached(nonce, aad, &mut buf, &mut tag)),
        "aes-siv-384" => ic_cipher::AesSiv384::new(key)
            .and_then(|c| c.seal_detached(nonce, aad, &mut buf, &mut tag)),
        "aes-siv-512" => ic_cipher::AesSiv512::new(key)
            .and_then(|c| c.seal_detached(nonce, aad, &mut buf, &mut tag)),
        "aes-128-ocb3" => ic_cipher::Aes128Ocb3::new(key)
            .and_then(|c| c.seal_detached(nonce, aad, &mut buf, &mut tag)),
        "aes-192-ocb3" => ic_cipher::Aes192Ocb3::new(key)
            .and_then(|c| c.seal_detached(nonce, aad, &mut buf, &mut tag)),
        "aes-256-ocb3" => ic_cipher::Aes256Ocb3::new(key)
            .and_then(|c| c.seal_detached(nonce, aad, &mut buf, &mut tag)),
        other => return Err(format!("unknown AEAD '{other}'; try aes-256-gcm")),
    }
    .map_err(|e| e.to_string())?;
    Ok((ic_core::codec::hex(&buf), ic_core::codec::hex(&tag)))
}

/// Verify and decrypt with an AEAD, returning the plaintext.
///
/// The AEAD wipes its buffer when the tag does not verify, so nothing
/// unauthenticated leaves this function; the error says only that it failed.
pub fn open_bytes(
    algorithm: &str,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8],
) -> Result<ic_core::Zeroizing<Vec<u8>>, String> {
    let mut buf = ic_core::Zeroizing::new(ciphertext.to_vec());
    let out: &mut [u8] = buf.get_mut();
    match algorithm {
        "aes-128-gcm" => {
            ic_cipher::Aes128Gcm::new(key).and_then(|c| c.open_detached(nonce, aad, out, tag))
        }
        "aes-192-gcm" => {
            ic_cipher::Aes192Gcm::new(key).and_then(|c| c.open_detached(nonce, aad, out, tag))
        }
        "aes-256-gcm" => {
            ic_cipher::Aes256Gcm::new(key).and_then(|c| c.open_detached(nonce, aad, out, tag))
        }
        "chacha20-poly1305" => ic_cipher::ChaCha20Poly1305::new(key)
            .and_then(|c| c.open_detached(nonce, aad, out, tag)),
        "xchacha20-poly1305" => ic_cipher::XChaCha20Poly1305::new(key)
            .and_then(|c| c.open_detached(nonce, aad, out, tag)),
        "aes-128-gcm-siv" => {
            ic_cipher::Aes128GcmSiv::new(key).and_then(|c| c.open_detached(nonce, aad, out, tag))
        }
        "aes-256-gcm-siv" => {
            ic_cipher::Aes256GcmSiv::new(key).and_then(|c| c.open_detached(nonce, aad, out, tag))
        }
        "aes-128-ccm" => {
            ic_cipher::Aes128Ccm::new(key).and_then(|c| c.open_detached(nonce, aad, out, tag))
        }
        "aes-256-ccm" => {
            ic_cipher::Aes256Ccm::new(key).and_then(|c| c.open_detached(nonce, aad, out, tag))
        }
        "aes-192-ccm" => {
            ic_cipher::Aes192Ccm::new(key).and_then(|c| c.open_detached(nonce, aad, out, tag))
        }
        "aes-siv-256" => {
            ic_cipher::AesSiv256::new(key).and_then(|c| c.open_detached(nonce, aad, out, tag))
        }
        "aes-siv-512" => {
            ic_cipher::AesSiv512::new(key).and_then(|c| c.open_detached(nonce, aad, out, tag))
        }
        "aes-siv-384" => {
            ic_cipher::AesSiv384::new(key).and_then(|c| c.open_detached(nonce, aad, out, tag))
        }
        "aes-128-ocb3" => {
            ic_cipher::Aes128Ocb3::new(key).and_then(|c| c.open_detached(nonce, aad, out, tag))
        }
        "aes-256-ocb3" => {
            ic_cipher::Aes256Ocb3::new(key).and_then(|c| c.open_detached(nonce, aad, out, tag))
        }
        "aes-192-ocb3" => {
            ic_cipher::Aes192Ocb3::new(key).and_then(|c| c.open_detached(nonce, aad, out, tag))
        }
        other => return Err(format!("unknown AEAD '{other}'; try aes-256-gcm")),
    }
    .map_err(|e| e.to_string())?;
    Ok(buf)
}

/// The signature algorithms `verify_signature` accepts.
pub const VERIFY_ALGORITHMS: &[&str] = &[
    "ed25519",
    "ecdsa-p256-sha256",
    "ecdsa-p384-sha384",
    "ecdsa-p521-sha512",
    "ecdsa-secp256k1-sha256",
    "ecdsa-brainpoolp256r1-sha256",
    "ecdsa-brainpoolp384r1-sha384",
    "ecdsa-brainpoolp512r1-sha512",
    "ml-dsa-44",
    "ml-dsa-65",
    "ml-dsa-87",
    "rsa-pkcs1-sha256",
    "rsa-pkcs1-sha384",
    "rsa-pkcs1-sha512",
    "rsa-pss-sha256",
    "rsa-pss-sha384",
    "rsa-pss-sha512",
];

/// Verify a signature, returning whether it is valid.
///
/// An invalid signature is `Ok(false)`, not an error: the question was asked
/// and answered. An error means the question could not be asked -- an unknown
/// algorithm, or a key or signature of the wrong shape.
///
/// Public keys are each algorithm's raw encoding (an uncompressed SEC1 point
/// for ECDSA, 32 bytes for Ed25519, FIPS 204's encoding for ML-DSA), except
/// RSA's, which is DER: a SubjectPublicKeyInfo, or a bare PKCS#1
/// `RSAPublicKey`. The two cannot be mistaken for each other -- one opens with
/// an AlgorithmIdentifier, the other with the modulus. `context` is ML-DSA's context
/// string and must be empty for every other algorithm.
pub fn verify_signature(
    algorithm: &str,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    context: &[u8],
) -> Result<bool, String> {
    use ic_core::traits::SignatureScheme;
    use ironcrypto::mldsa;

    if !algorithm.starts_with("ml-dsa") && !context.is_empty() {
        return Err(format!("{algorithm} takes no context string"));
    }
    let answer = |r: ic_core::Result<()>| match r {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == ic_core::ErrorKind::AuthenticationFailed => Ok(false),
        Err(e) => Err(e.to_string()),
    };
    macro_rules! mldsa {
        ($m:ident) => {{
            let pk: &[u8; mldsa::$m::PUBLIC_KEY_LEN] = public_key.try_into().map_err(|_| {
                format!(
                    "{algorithm} public key must be {} bytes",
                    mldsa::$m::PUBLIC_KEY_LEN
                )
            })?;
            let sig: &[u8; mldsa::$m::SIGNATURE_LEN] = signature.try_into().map_err(|_| {
                format!(
                    "{algorithm} signature must be {} bytes",
                    mldsa::$m::SIGNATURE_LEN
                )
            })?;
            if context.len() > 255 {
                return Err("ml-dsa context must be at most 255 bytes".to_string());
            }
            Ok(mldsa::$m::verify(pk, message, context, sig))
        }};
    }
    let rsa_key = || -> Result<ic_rsa::RsaPublicKey, String> {
        let (modulus, exponent) = match ic_pkix::PublicKeyInfo::from_der(public_key) {
            Ok(ic_pkix::PublicKeyInfo::Rsa { modulus, exponent }) => (modulus, exponent),
            Ok(_) => return Err("that SubjectPublicKeyInfo is not an RSA key".to_string()),
            Err(_) => ic_pkix::parse_rsa_public_key(public_key).map_err(|e| {
                format!(
                    "an RSA public key must be DER, a SubjectPublicKeyInfo or a PKCS#1 \
                     RSAPublicKey: {}",
                    e.kind().id()
                )
            })?,
        };
        ic_rsa::RsaPublicKey::from_components(modulus, exponent).map_err(|e| e.to_string())
    };
    match algorithm {
        "ed25519" => answer(ic_ec::Ed25519::verify(public_key, message, signature)),
        "ecdsa-p256-sha256" => answer(ic_ec::p256::EcdsaP256Sha256::verify(
            public_key, message, signature,
        )),
        "ecdsa-p384-sha384" => answer(ic_ec::p384::EcdsaP384Sha384::verify(
            public_key, message, signature,
        )),
        "ecdsa-p521-sha512" => answer(ic_ec::p521::EcdsaP521Sha512::verify(
            public_key, message, signature,
        )),
        "ecdsa-secp256k1-sha256" => answer(ic_ec::secp256k1::EcdsaSecp256k1Sha256::verify(
            public_key, message, signature,
        )),
        "ecdsa-brainpoolp256r1-sha256" => answer(
            ic_ec::brainpool::p256r1::EcdsaBrainpoolP256r1Sha256::verify(
                public_key, message, signature,
            ),
        ),
        "ecdsa-brainpoolp384r1-sha384" => answer(
            ic_ec::brainpool::p384r1::EcdsaBrainpoolP384r1Sha384::verify(
                public_key, message, signature,
            ),
        ),
        "ecdsa-brainpoolp512r1-sha512" => answer(
            ic_ec::brainpool::p512r1::EcdsaBrainpoolP512r1Sha512::verify(
                public_key, message, signature,
            ),
        ),
        "ml-dsa-44" => mldsa!(sign44),
        "ml-dsa-65" => mldsa!(sign),
        "ml-dsa-87" => mldsa!(sign87),
        "rsa-pkcs1-sha256" => answer(ic_rsa::Pkcs1Sha256::verify(&rsa_key()?, message, signature)),
        "rsa-pkcs1-sha384" => answer(ic_rsa::Pkcs1Sha384::verify(&rsa_key()?, message, signature)),
        "rsa-pkcs1-sha512" => answer(ic_rsa::Pkcs1Sha512::verify(&rsa_key()?, message, signature)),
        "rsa-pss-sha256" => answer(ic_rsa::PssSha256::verify(&rsa_key()?, message, signature)),
        "rsa-pss-sha384" => answer(ic_rsa::PssSha384::verify(&rsa_key()?, message, signature)),
        "rsa-pss-sha512" => answer(ic_rsa::PssSha512::verify(&rsa_key()?, message, signature)),
        other => Err(format!(
            "unknown signature algorithm '{other}'; one of {}",
            VERIFY_ALGORITHMS.join(", ")
        )),
    }
}

/// Derive `length` bytes with HKDF (RFC 5869).
pub fn hkdf_bytes(
    algorithm: &str,
    ikm: &[u8],
    salt: &[u8],
    info: &[u8],
    length: usize,
) -> Result<ic_core::Zeroizing<Vec<u8>>, String> {
    use ic_core::traits::Kdf;
    use ironcrypto::{kdf::Hkdf, mac};
    if length == 0 {
        return Err("length must be at least 1".to_string());
    }
    let mut out = ic_core::Zeroizing::new(vec![0u8; length]);
    let o: &mut [u8] = out.get_mut();
    match algorithm {
        "hkdf-sha2-256" => Hkdf::<mac::HmacSha256>::derive(ikm, salt, info, o),
        "hkdf-sha2-384" => Hkdf::<mac::HmacSha384>::derive(ikm, salt, info, o),
        "hkdf-sha2-512" => Hkdf::<mac::HmacSha512>::derive(ikm, salt, info, o),
        other => {
            return Err(format!(
                "unknown KDF '{other}'; one of hkdf-sha2-256, hkdf-sha2-384, hkdf-sha2-512"
            ))
        }
    }
    .map_err(|e| e.to_string())?;
    Ok(out)
}

/// A fresh random nonce for `algorithm`, from the OS-seeded DRBG.
///
/// 96 bits for every AEAD but XChaCha20-Poly1305, whose nonce is 192. A
/// random 96-bit nonce is SP 800-38D section 8.2.2's construction: safe for
/// up to 2^32 messages under one key, which
/// `GcmLimits::MAX_RANDOM_NONCE_INVOCATIONS` records. A random 192-bit one has
/// no such limit in practice, which is what XChaCha20-Poly1305 is for.
pub fn random_nonce(algorithm: &str) -> Result<Vec<u8>, String> {
    let len = match algorithm {
        "xchacha20-poly1305" => 24,
        _ => 12,
    };
    let mut rng = ic_drbg::Rng::from_os().map_err(|e| e.to_string())?;
    let mut nonce = vec![0u8; len];
    rng.fill(&mut nonce).map_err(|e| e.to_string())?;
    Ok(nonce)
}

/// How many (key, nonce) pairs a process remembers before it stops accepting
/// caller-chosen nonces. At 32 bytes each, 2^16 of them is 2 MiB.
const NONCE_MEMORY: usize = 1 << 16;

/// Record that `nonce` is about to be used under `key`, refusing a pair this
/// process has sealed under before.
///
/// Each pair is kept as HMAC-SHA256 under a key drawn for this process, so
/// what is remembered reveals neither the key nor which keys were used. The
/// memory is per process: it catches an agent repeating itself within one
/// session, not reuse across sessions, which only a nonce it never chose can
/// rule out. Once full, a caller-chosen nonce is refused, and the caller is
/// told to omit it; drawn nonces are still recorded while there is room.
pub fn claim_nonce(key: &[u8], nonce: &[u8]) -> Result<(), String> {
    use ic_core::traits::Mac;
    use std::collections::BTreeSet;
    use std::sync::{Mutex, OnceLock};

    struct Memory {
        key: ic_core::Zeroizing<[u8; 32]>,
        seen: BTreeSet<[u8; 32]>,
    }
    static MEMORY: OnceLock<Mutex<Memory>> = OnceLock::new();
    if MEMORY.get().is_none() {
        // Without a key the fingerprints would be unkeyed hashes of key
        // material, which is not something to hold.
        let mut key = ic_core::Zeroizing::new([0u8; 32]);
        ic_drbg::Rng::from_os()
            .and_then(|mut r| r.fill(key.get_mut()))
            .map_err(|e| e.to_string())?;
        // Losing a race to another thread is fine: its key serves as well.
        let _ = MEMORY.set(Mutex::new(Memory {
            key,
            seen: BTreeSet::new(),
        }));
    }
    let mut memory = MEMORY
        .get()
        .ok_or("nonce memory unavailable")?
        .lock()
        .map_err(|_| "nonce memory poisoned".to_string())?;

    // Length-prefix the key so that no (key, nonce) split collides with
    // another, and stream it into the MAC rather than copying it.
    let mut mac = ic_mac::HmacSha256::new(memory.key.get()).map_err(|e| e.to_string())?;
    mac.update(&(key.len() as u64).to_be_bytes());
    mac.update(key);
    mac.update(nonce);
    let fingerprint: [u8; 32] = mac.finalize().map_err(|e| e.to_string())?;

    if memory.seen.contains(&fingerprint) {
        return Err(
            "this (key, nonce) pair has already been used to seal; reusing it breaks the \
             AEAD. Omit the nonce to have a fresh one drawn."
                .to_string(),
        );
    }
    if memory.seen.len() >= NONCE_MEMORY {
        return Err(
            "this server can no longer check caller-chosen nonces for reuse; omit the nonce \
             to have a fresh one drawn, or use a new key."
                .to_string(),
        );
    }
    memory.seen.insert(fingerprint);
    Ok(())
}

/// Generate `n` random bytes from the OS-seeded DRBG, as hex.
use std::collections::BTreeMap;

/// Describe a key given as DER or PEM, without doing anything with it.
///
/// This is the first question anyone has about a key file, human or agent:
/// what is it? Answering it needs no private material and no cryptography, so
/// it is safe to run on anything.
pub fn key_json(input: &[u8]) -> Result<Json, String> {
    let (der, container, label) = unwrap_pem(input)?;

    // Try the public form first, then the private one. A file is one or the
    // other, and the two structures are distinguishable: PrivateKeyInfo starts
    // with a version INTEGER where SubjectPublicKeyInfo starts with a SEQUENCE.
    if let Ok(key) = ic_pkix::PublicKeyInfo::from_der(&der) {
        return Ok(public_key_json(&key, container, label.as_deref()));
    }
    match ic_pkix::PrivateKeyInfo::from_der(&der) {
        Ok(key) => Ok(private_key_json(&key, container, label.as_deref())),
        Err(e) => Err(format!("not a recognizable key: {}", e.kind().id())),
    }
}

/// Strip a PEM wrapper if there is one, returning the DER plus what was around
/// it.
fn unwrap_pem(input: &[u8]) -> Result<(Vec<u8>, &'static str, Option<String>), String> {
    let text = core::str::from_utf8(input).unwrap_or("");
    let Some(begin) = text.find("-----BEGIN ") else {
        return Ok((input.to_vec(), "der", None));
    };
    let rest = &text[begin + 11..];
    let end = rest.find("-----").ok_or("malformed pem header")?;
    let label = rest[..end].to_string();

    let mut out = vec![0u8; input.len()];
    let n = ic_pkix::pem::decode(&label, input, &mut out)
        .map_err(|e| format!("pem: {}", e.kind().id()))?;
    out.truncate(n);
    Ok((out, "pem", Some(label)))
}

fn key_common(
    algorithm: ic_pkix::KeyAlgorithm,
    container: &str,
    label: Option<&str>,
) -> BTreeMap<String, Json> {
    let mut fields = BTreeMap::new();
    fields.insert("algorithm".to_string(), Json::str(algorithm.id()));
    fields.insert("container".to_string(), Json::str(container));
    if let Some(label) = label {
        fields.insert("pemLabel".to_string(), Json::str(label));
    }
    fields
}

fn public_key_json(key: &ic_pkix::PublicKeyInfo<'_>, container: &str, label: Option<&str>) -> Json {
    let mut fields = key_common(key.algorithm(), container, label);
    fields.insert("kind".to_string(), Json::str("public"));
    match key {
        ic_pkix::PublicKeyInfo::Rsa { modulus, exponent } => {
            fields.insert("bits".to_string(), Json::num(modulus_bits(modulus) as f64));
            fields.insert("publicExponent".to_string(), Json::num(*exponent as f64));
        }
        ic_pkix::PublicKeyInfo::Ec { point, .. } => {
            fields.insert("pointBytes".to_string(), Json::num(point.len() as f64));
        }
        ic_pkix::PublicKeyInfo::Unsupported { oid } => {
            fields.insert("oid".to_string(), Json::str(dotted_oid(oid)));
        }
        _ => {}
    }
    if let Some(entry) = ontology_entry(key.algorithm()) {
        fields.insert("ontologyId".to_string(), Json::str(entry));
    }
    Json::Object(fields)
}

fn private_key_json(
    key: &ic_pkix::PrivateKeyInfo<'_>,
    container: &str,
    label: Option<&str>,
) -> Json {
    let mut fields = key_common(key.algorithm(), container, label);
    fields.insert("kind".to_string(), Json::str("private"));
    match key {
        ic_pkix::PrivateKeyInfo::Rsa {
            modulus,
            public_exponent,
            ..
        } => {
            fields.insert("bits".to_string(), Json::num(modulus_bits(modulus) as f64));
            fields.insert(
                "publicExponent".to_string(),
                Json::num(*public_exponent as f64),
            );
        }
        ic_pkix::PrivateKeyInfo::Ec { public_key, .. } => {
            fields.insert("hasPublicKey".to_string(), Json::Bool(public_key.is_some()));
        }
        ic_pkix::PrivateKeyInfo::Unsupported { oid } => {
            fields.insert("oid".to_string(), Json::str(dotted_oid(oid)));
        }
        _ => {}
    }
    if let Some(entry) = ontology_entry(key.algorithm()) {
        fields.insert("ontologyId".to_string(), Json::str(entry));
    }
    Json::Object(fields)
}

/// Bit length of a minimal big-endian integer.
fn modulus_bits(modulus: &[u8]) -> usize {
    match modulus.iter().position(|b| *b != 0) {
        Some(first) => (modulus.len() - first) * 8 - modulus[first].leading_zeros() as usize,
        None => 0,
    }
}

/// Render OID content bytes as a dotted string, so an unrecognized algorithm
/// can be looked up rather than merely reported as unknown.
fn dotted_oid(oid: &[u8]) -> String {
    let mut arcs: Vec<u64> = Vec::new();
    let mut value = 0u64;
    for (i, byte) in oid.iter().enumerate() {
        value = (value << 7) | (*byte & 0x7f) as u64;
        if byte & 0x80 == 0 {
            if i == 0 || arcs.is_empty() {
                // The first byte encodes two arcs: 40 * first + second.
                let first = core::cmp::min(value / 40, 2);
                arcs.push(first);
                arcs.push(value - first * 40);
            } else {
                arcs.push(value);
            }
            value = 0;
        }
    }
    arcs.iter()
        .map(|a| a.to_string())
        .collect::<Vec<_>>()
        .join(".")
}

/// The ontology entry a key algorithm points at, where there is exactly one.
///
/// RSA deliberately has none: a key does not fix the padding, so `rsa-pss-*`
/// and `rsa-pkcs1-*` are both reachable from the same key and the caller has to
/// choose.
fn ontology_entry(algorithm: ic_pkix::KeyAlgorithm) -> Option<&'static str> {
    match algorithm {
        ic_pkix::KeyAlgorithm::EcP256 => Some("ecdsa-p256-sha256"),
        ic_pkix::KeyAlgorithm::EcP384 => Some("ecdsa-p384-sha384"),
        ic_pkix::KeyAlgorithm::EcP521 => Some("ecdsa-p521-sha512"),
        ic_pkix::KeyAlgorithm::Ed25519 => Some("ed25519"),
        ic_pkix::KeyAlgorithm::Ed448 => Some("ed448"),
        ic_pkix::KeyAlgorithm::X25519 => Some("x25519"),
        ic_pkix::KeyAlgorithm::Rsa | ic_pkix::KeyAlgorithm::Unknown => None,
        // `KeyAlgorithm` is non-exhaustive: an algorithm added later has no
        // entry here until one is written for it.
        _ => None,
    }
}

/// The encodings `random` writes: what `openssl rand -hex` and `-base64` do.
pub const RANDOM_ENCODINGS: [&str; 2] = ["hex", "base64"];

/// Generate `n` random bytes from the OS-seeded DRBG, in `encoding`.
///
/// One to 1024 bytes: enough for any key, nonce, salt or token, and small
/// enough that a caller cannot use this to drain the generator. The bytes
/// come from `ic_drbg::Rng::from_os`, never from the operating system
/// directly.
pub fn random_encoded(n: usize, encoding: &str) -> Result<String, String> {
    if n == 0 || n > 1024 {
        return Err("request between 1 and 1024 bytes".to_string());
    }
    if !RANDOM_ENCODINGS.contains(&encoding) {
        return Err(format!(
            "encoding must be one of: {}",
            RANDOM_ENCODINGS.join(", ")
        ));
    }
    let mut rng = ic_drbg::Rng::from_os().map_err(|e| e.to_string())?;
    let mut out = vec![0u8; n];
    rng.fill(&mut out).map_err(|e| e.to_string())?;
    Ok(match encoding {
        "base64" => {
            let mut text = vec![0u8; n.div_ceil(3) * 4];
            ic_core::codec::base64_encode(&out, &mut text).map_err(|e| e.to_string())?;
            String::from_utf8(text).map_err(|e| e.to_string())?
        }
        _ => ic_core::codec::hex(&out),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The controls export's shape, held to its schema number.
    ///
    /// Another project reads this to write compliance evidence. If a field
    /// here is removed or renamed, this fails, and the right fix is a new
    /// schema number and a note to that project, not a change to this list.
    #[test]
    fn the_controls_export_has_the_shape_its_schema_names() {
        fn keys(v: &Json) -> Vec<String> {
            // The map is ordered, so the keys come out sorted.
            match v {
                Json::Object(map) => map.keys().cloned().collect(),
                other => panic!("not an object: {other:?}"),
            }
        }
        let all = controls_json(None, None, None).unwrap();
        assert_eq!(
            all.get("schema").and_then(|v| v.as_str()),
            Some("ironcrypto-controls/1")
        );
        assert_eq!(
            all.get("version").and_then(|v| v.as_str()),
            Some(ironcrypto::VERSION)
        );
        assert_eq!(
            keys(&all),
            [
                "controls",
                "count",
                "cvePosture",
                "fipsValidated",
                "schema",
                "totals",
                "unmet",
                "version"
            ]
        );
        assert_eq!(
            keys(all.get("totals").unwrap()),
            ["met", "notApplicable", "partial", "unmet"]
        );
        // Never validated until a certificate exists.
        assert_eq!(all.get("fipsValidated"), Some(&Json::Bool(false)));

        let controls = all.get("controls").and_then(|v| v.as_array()).unwrap();
        assert_eq!(controls.len(), frameworks::CONTROLS.len());
        let mut states = std::collections::BTreeMap::new();
        for control in controls {
            assert_eq!(
                keys(control),
                [
                    "algorithms",
                    "bearing",
                    "compliance",
                    "description",
                    "framework",
                    "frameworkName",
                    "id",
                    "standards",
                    "title"
                ]
            );
            let compliance = control.get("compliance").unwrap();
            let state = compliance
                .get("state")
                .and_then(|v| v.as_str())
                .unwrap()
                .to_string();
            states.entry(state).or_insert_with(|| keys(compliance));
        }
        // Each state carries what a reader needs to state it honestly: the
        // evidence for what is met, the gap for what is partial, the reason
        // for the rest.
        assert_eq!(states["met"], ["evidence", "file", "state"]);
        assert_eq!(states["partial"], ["evidence", "file", "gap", "state"]);
        assert_eq!(states["unmet"], ["reason", "state"]);
        assert_eq!(states["not-applicable"], ["reason", "state"]);
        assert_eq!(states.len(), 4, "every state appears in the table");
    }

    #[test]
    fn entry_json_round_trips_through_the_parser() {
        for e in ic_ontology::all() {
            let text = entry_json(e).to_string();
            let parsed = ic_json::parse(&text)
                .unwrap_or_else(|err| panic!("{} produced invalid JSON: {err}", e.id));
            assert_eq!(parsed.get("id").unwrap().as_str(), Some(e.id));
        }
    }

    #[test]
    fn list_filters_and_rejects_unknown_vocabulary() {
        let aeads = list(Some("aead"), None, false, true).unwrap();
        assert!(aeads.iter().any(|e| e.id == "aes-256-gcm"));
        assert!(list(Some("not-a-class"), None, false, false).is_err());
        assert!(list(None, Some("not-a-purpose"), false, false).is_err());

        let fips_aeads = list(Some("aead"), None, true, true).unwrap();
        assert!(!fips_aeads.iter().any(|e| e.id == "chacha20-poly1305"));
    }

    #[test]
    fn recommend_json_reports_availability_honestly() {
        let ok = recommend_json("encrypt-message", true, false, false, false, &[]).unwrap();
        assert_eq!(ok.get("status").unwrap().as_str(), Some("ok"));
        assert_eq!(ok.get("recommended").unwrap().as_str(), Some("aes-256-gcm"));
        assert_eq!(ok.get("preference").unwrap().as_str(), Some("cnsa-2.0"));

        assert_eq!(ok.get("quantumSafe"), Some(&Json::Bool(true)));
        // With nothing excluded the strength reported is the entry's rating.
        let gcm = ic_ontology::get("aes-256-gcm").unwrap().strength;
        assert_eq!(
            ok.get("classicalBits").unwrap().as_i64(),
            Some(i64::from(gcm.classical))
        );
        assert_eq!(
            ok.get("quantumBits").unwrap().as_i64(),
            Some(i64::from(gcm.quantum))
        );

        // Under a FIPS policy the CNSA 2.0 ranking has no approved hybrid, so
        // it answers P-384, approved, flagged not quantum-safe, with how to
        // pair it; never ML-DSA-87 or ML-KEM-1024 alone, never P-256.
        for (intent, want, lattice) in [
            ("sign-data", "ecdsa-p384-sha384", "ML-DSA-87"),
            ("agree-key", "ecdh-p384", "ML-KEM-1024"),
        ] {
            let r = recommend_json(intent, true, false, false, false, &[]).unwrap();
            assert_eq!(r.get("status").unwrap().as_str(), Some("ok"));
            assert_eq!(r.get("recommended").unwrap().as_str(), Some(want));
            assert_eq!(r.get("quantumSafe"), Some(&Json::Bool(false)));
            let why = r.get("rationale").unwrap().as_str().unwrap();
            assert!(why.starts_with("Not quantum-safe."), "{why}");
            assert!(
                why.contains(lattice) && why.contains("approved-mode"),
                "{why}"
            );
        }
        // With a quantum floor as well, nothing approved is left: impossible,
        // with the reason.
        let signing = recommend_json("sign-data", true, true, false, false, &[]).unwrap();
        assert_eq!(signing.get("status").unwrap().as_str(), Some("impossible"));
        let why = signing.get("explanation").unwrap().as_str().unwrap();
        assert!(
            why.contains("Neither hybrid signature is approved-mode"),
            "{why}"
        );

        // Under compat the approved scheme is chosen, never the
        // available-but-unapproved Ed25519.
        let signing = recommend_json("sign-data", true, false, false, true, &[]).unwrap();
        assert_eq!(signing.get("status").unwrap().as_str(), Some("ok"));
        assert_eq!(signing.get("preference").unwrap().as_str(), Some("compat"));
        assert_eq!(
            signing.get("recommended").unwrap().as_str(),
            Some("ecdsa-p256-sha256")
        );

        // Post-quantum key agreement was the example of declining here, because
        // ML-KEM-768 was implemented but not vector-tested. It is checked
        // against ACVP now, so it is offered.
        let pq = recommend_json("agree-key", false, true, false, false, &[]).unwrap();
        assert_eq!(pq.get("status").unwrap().as_str(), Some("ok"));
        // The category 5 hybrid since 2026-11-30, not ML-KEM alone.
        assert_eq!(
            pq.get("recommended").unwrap().as_str(),
            Some("mlkem1024-p384")
        );

        // Something genuinely unsatisfiable still declines, which is the
        // behaviour those lines were really there to protect: this asks for a
        // FIPS-approved signature and would rather have nothing than Ed25519.
        for compat in [false, true] {
            let signing = recommend_json("sign-data", true, false, false, compat, &[]).unwrap();
            assert_ne!(
                signing.get("recommended").unwrap().as_str(),
                Some("ed25519")
            );
        }
    }

    #[test]
    fn digest_matches_the_library() {
        assert_eq!(
            digest_hex("sha2-256", b"abc").unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            digest_hex("sha256", b"abc").unwrap(),
            digest_hex("sha2-256", b"abc").unwrap()
        );
    }

    /// Asking for a hash by the name of a cipher should explain the category
    /// error rather than just saying "unknown".
    #[test]
    fn digest_rejects_non_hashes_with_a_useful_message() {
        let err = digest_hex("aes-256-gcm", b"abc").unwrap_err();
        assert!(err.contains("aead"), "got: {err}");
        let err = digest_hex("sha-1", b"abc").unwrap_err();
        assert!(err.contains("not available"), "got: {err}");
    }

    #[test]
    fn hmac_matches_the_library() {
        assert_eq!(
            hmac_hex("hmac-sha2-256", &[0x0b; 20], b"Hi There").unwrap(),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert!(hmac_hex("hmac-md5", b"k", b"m").is_err());
    }

    #[test]
    fn seal_produces_a_ciphertext_and_tag() {
        let (ct, tag) = seal_hex("aes-256-gcm", &[0u8; 32], &[0u8; 12], b"", b"data").unwrap();
        assert_eq!(ct.len(), 8, "4 bytes of ciphertext in hex");
        assert_eq!(tag.len(), 32);
        assert!(seal_hex("aes-256-gcm", &[0u8; 16], &[0u8; 12], b"", b"x").is_err());
    }

    #[test]
    fn selftest_report_is_complete() {
        let report = selftest_json(None).unwrap();
        assert_eq!(report.get("failed").unwrap().as_i64(), Some(0));
        assert_eq!(report.get("allPassed").unwrap().as_bool(), Some(true));
        assert_eq!(report.get("integrityCheck").unwrap().as_bool(), Some(true));

        let one = selftest_json(Some("sha2-256")).unwrap();
        assert_eq!(one.get("passed").unwrap().as_bool(), Some(true));
        assert!(selftest_json(Some("nope")).is_err());
    }

    #[test]
    fn capabilities_do_not_overclaim() {
        let caps = capabilities_json();
        let text = caps.to_string();
        assert!(text.contains("NOT been submitted"));
        let list = caps.get("capabilities").unwrap();
        match list {
            Json::Array(items) => {
                let fips = items
                    .iter()
                    .find(|c| c.get("id").unwrap().as_str() == Some("fips-validated"))
                    .unwrap();
                assert_eq!(fips.get("present").unwrap().as_bool(), Some(false));
            }
            _ => panic!("expected an array"),
        }
    }

    #[test]
    fn random_respects_its_bounds() {
        assert_eq!(random_encoded(16, "hex").unwrap().len(), 32);
        assert!(random_encoded(0, "hex").is_err());
        assert!(random_encoded(4096, "hex").is_err());
        assert_ne!(
            random_encoded(32, "hex").unwrap(),
            random_encoded(32, "hex").unwrap()
        );

        // Base64 is the same request in another alphabet: it decodes to the
        // length asked for, at every remainder of three, with its padding.
        for n in [1usize, 2, 3, 16, 31, 32, 1024] {
            let text = random_encoded(n, "base64").unwrap();
            assert_eq!(text.len(), n.div_ceil(3) * 4, "{n} bytes");
            let mut back = vec![0u8; text.len()];
            let len = ic_core::codec::base64_decode(text.as_bytes(), &mut back).unwrap();
            assert_eq!(len, n);
            assert_eq!(random_encoded(n, "hex").unwrap().len(), 2 * n);
        }
        assert!(random_encoded(16, "base32").is_err());
        assert!(random_encoded(0, "base64").is_err());
        assert!(random_encoded(1025, "base64").is_err());
    }

    #[test]
    fn error_catalog_is_exported() {
        match errors_json() {
            Json::Array(items) => {
                assert!(!items.is_empty());
                assert!(items
                    .iter()
                    .any(|d| d.get("id").unwrap().as_str() == Some("authentication-failed")));
            }
            _ => panic!("expected an array"),
        }
    }
}

#[cfg(test)]
mod key_tests {
    use super::*;

    /// An Ed25519 public key in SPKI form. The base64 prefix `MCowBQYDK2Vw` is
    /// what every Ed25519 public key starts with, which makes this vector
    /// checkable against any other implementation's output.
    const ED25519_PUB: &str = "-----BEGIN PUBLIC KEY-----
        MCowBQYDK2VwAyEAyFOtDwzSthmuqSzuxP1Wok1kmdWEznklfkXP2BObYKc=
        -----END PUBLIC KEY-----
";

    fn field(json: &Json, key: &str) -> String {
        json.get(key)
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string()
    }

    #[test]
    fn a_pem_public_key_is_identified() {
        let json = key_json(ED25519_PUB.as_bytes()).unwrap();
        assert_eq!(field(&json, "algorithm"), "ed25519");
        assert_eq!(field(&json, "kind"), "public");
        assert_eq!(field(&json, "container"), "pem");
        assert_eq!(field(&json, "pemLabel"), "PUBLIC KEY");
        assert_eq!(field(&json, "ontologyId"), "ed25519");
    }

    /// The same key without its PEM wrapper must identify the same way.
    #[test]
    fn a_bare_der_key_is_identified() {
        let mut der = vec![0u8; 256];
        let n = ic_pkix::pem::decode("PUBLIC KEY", ED25519_PUB.as_bytes(), &mut der).unwrap();
        let json = key_json(&der[..n]).unwrap();
        assert_eq!(field(&json, "algorithm"), "ed25519");
        assert_eq!(field(&json, "container"), "der");
        assert!(json.get("pemLabel").is_none());
    }

    #[test]
    fn a_private_key_is_reported_as_private() {
        let seed = [0x42u8; 32];
        let mut der = [0u8; 128];
        let n = ic_pkix::PrivateKeyInfo::Ed25519(&seed)
            .to_der(&mut der)
            .unwrap();
        let json = key_json(&der[..n]).unwrap();
        assert_eq!(field(&json, "kind"), "private");
        assert_eq!(field(&json, "algorithm"), "ed25519");
    }

    /// Nothing secret may appear in what `key_inspect` hands back.
    ///
    /// The tool tells agents it is "safe to run on an unknown file" because it
    /// "parses structure only". An agent relays that output into a transcript,
    /// a log, or another model's context, so the claim has to be true of the
    /// bytes, not just of the code: a field added later that echoes part of a
    /// key would be caught here and nowhere else.
    ///
    /// Each secret is filled with a byte pattern that occurs nowhere in a
    /// structural answer, and the search is over the serialized response rather
    /// than any particular field, since the risk is a field nobody thought to
    /// look at.
    #[test]
    fn inspecting_a_private_key_reveals_nothing_secret() {
        /// Distinctive enough that a match is not a coincidence: 8 bytes, and
        /// not a length, an exponent, or anything else structural.
        const SECRET: [u8; 8] = [0xde, 0xad, 0xbe, 0xef, 0xfe, 0xed, 0xfa, 0xce];

        fn secret_of(len: usize) -> Vec<u8> {
            let mut v: Vec<u8> = SECRET.iter().copied().cycle().take(len).collect();
            // A leading zero would be stripped as non-minimal; keep it high so
            // the value survives DER encoding intact.
            v[0] = 0xde;
            v
        }

        fn assert_absent(what: &str, json: &Json, secret: &[u8]) {
            let rendered = json.to_string();

            // Hex, both cases, since that is how bytes would most likely be
            // rendered if something did emit them.
            let hex = ic_core::codec::hex(secret);
            assert!(
                !rendered.contains(&hex) && !rendered.contains(&hex.to_uppercase()),
                "{what}: the response contains the secret as hex:\n{rendered}"
            );

            // Base64, as a PEM body would carry it.
            let mut b64 = String::new();
            const ALPHABET: &[u8] =
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            for chunk in secret.chunks(3) {
                let mut block = [0u8; 3];
                block[..chunk.len()].copy_from_slice(chunk);
                let n = u32::from_be_bytes([0, block[0], block[1], block[2]]);
                for i in 0..4 {
                    b64.push(ALPHABET[((n >> (18 - 6 * i)) & 0x3f) as usize] as char);
                }
            }
            // Trimmed, because the secret may be embedded mid-stream and so not
            // aligned to a 3-byte boundary at either end.
            let core = &b64[4..b64.len() - 4];
            assert!(
                !rendered.contains(core),
                "{what}: the response contains the secret as base64:\n{rendered}"
            );

            // And raw, in case a byte string were passed through as text.
            let raw: String = secret.iter().map(|b| *b as char).collect();
            assert!(
                !rendered.contains(&raw),
                "{what}: the response contains the secret verbatim"
            );
        }

        let mut examined = 0;

        // Ed25519: the whole seed is secret.
        let seed = secret_of(32);
        let mut der = [0u8; 128];
        let n = ic_pkix::PrivateKeyInfo::Ed25519(&seed)
            .to_der(&mut der)
            .unwrap();
        let json = key_json(&der[..n]).unwrap();
        assert_eq!(field(&json, "kind"), "private", "the key must have parsed");
        assert_absent("ed25519", &json, &seed);
        examined += 1;

        // X25519: likewise.
        let scalar = secret_of(32);
        let n = ic_pkix::PrivateKeyInfo::X25519(&scalar)
            .to_der(&mut der)
            .unwrap();
        let json = key_json(&der[..n]).unwrap();
        assert_eq!(field(&json, "kind"), "private");
        assert_absent("x25519", &json, &scalar);
        examined += 1;

        // P-256: the scalar is secret, the point is not.
        let scalar = secret_of(32);
        let point = [0x04u8; 65];
        let mut der = [0u8; 256];
        let n = ic_pkix::PrivateKeyInfo::Ec {
            algorithm: ic_pkix::KeyAlgorithm::EcP256,
            private_key: &scalar,
            public_key: Some(&point),
        }
        .to_der(&mut der)
        .unwrap();
        let json = key_json(&der[..n]).unwrap();
        assert_eq!(field(&json, "kind"), "private");
        assert_eq!(
            json.get("hasPublicKey").unwrap().as_bool(),
            Some(true),
            "the point was supplied and should be reported present"
        );
        assert_absent("ec-p256", &json, &scalar);
        examined += 1;

        // RSA: every field but the modulus and the public exponent is secret,
        // and each is checked on its own so one being echoed is not masked by
        // the others.
        let modulus = {
            let mut m = vec![0xa7u8; 256];
            m[0] = 0xd1;
            m
        };
        let private_exponent = secret_of(256);
        let prime1 = secret_of(128);
        let prime2 = {
            let mut v = secret_of(128);
            v[1] = 0xad;
            v
        };
        let exponent1 = secret_of(128);
        let exponent2 = secret_of(128);
        let coefficient = secret_of(128);
        let mut der = vec![0u8; 4096];
        let n = ic_pkix::PrivateKeyInfo::Rsa {
            modulus: &modulus,
            public_exponent: 65537,
            private_exponent: &private_exponent,
            prime1: &prime1,
            prime2: &prime2,
            exponent1: &exponent1,
            exponent2: &exponent2,
            coefficient: &coefficient,
        }
        .to_der(&mut der)
        .unwrap();
        let json = key_json(&der[..n]).unwrap();
        assert_eq!(field(&json, "kind"), "private");
        assert_eq!(
            json.get("bits").unwrap().as_i64(),
            Some(2048),
            "the structural answer must still be right"
        );
        for (name, secret) in [
            ("privateExponent", &private_exponent),
            ("prime1", &prime1),
            ("prime2", &prime2),
            ("exponent1", &exponent1),
            ("exponent2", &exponent2),
            ("coefficient", &coefficient),
        ] {
            assert_absent(&format!("rsa {name}"), &json, secret);
        }
        examined += 1;

        // Every private variant but `Unsupported`, which holds an OID and no
        // key material. A floor, so a variant quietly dropped from this list
        // does not leave the test passing on fewer.
        assert_eq!(examined, 4, "not every private key form was inspected");
    }

    /// RSA reports its size, and deliberately reports no single ontology entry:
    /// the key does not choose between PSS and PKCS#1 v1.5.
    #[test]
    fn an_rsa_key_reports_its_size_but_not_a_padding() {
        let mut modulus = [0xa7u8; 256];
        modulus[0] = 0xd1;
        let mut der = [0u8; 512];
        let n = ic_pkix::PublicKeyInfo::Rsa {
            modulus: &modulus,
            exponent: 65537,
        }
        .to_der(&mut der)
        .unwrap();

        let json = key_json(&der[..n]).unwrap();
        assert_eq!(field(&json, "algorithm"), "rsa");
        assert_eq!(json.get("bits").unwrap().as_i64(), Some(2048));
        assert_eq!(json.get("publicExponent").unwrap().as_i64(), Some(65537));
        assert!(
            json.get("ontologyId").is_none(),
            "an rsa key does not name a padding"
        );
    }

    #[test]
    fn modulus_bits_counts_from_the_top_set_bit() {
        assert_eq!(modulus_bits(&[0x80]), 8);
        assert_eq!(modulus_bits(&[0x01]), 1);
        assert_eq!(modulus_bits(&[0x00, 0x01]), 1);
        assert_eq!(modulus_bits(&[0xff, 0xff]), 16);
        assert_eq!(modulus_bits(&[]), 0);
        assert_eq!(modulus_bits(&[0x00, 0x00]), 0);
    }

    /// The dotted form is what makes an unrecognized algorithm actionable: the
    /// caller can look the number up. Checked against arcs whose encoding is
    /// documented in X.690 and RFC 5480.
    #[test]
    fn unknown_algorithms_report_a_dotted_oid() {
        // DSA, 1.2.840.10040.4.1.
        let dsa: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x38, 0x04, 0x01];
        assert_eq!(dotted_oid(dsa), "1.2.840.10040.4.1");
        assert_eq!(dotted_oid(&[0x2b, 0x65, 0x70]), "1.3.101.112");
        assert_eq!(dotted_oid(&[0x88, 0x37, 0x03]), "2.999.3");

        let spki: &[u8] = &[
            0x30, 0x10, 0x30, 0x09, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x38, 0x04, 0x01, 0x03,
            0x03, 0x00, 0x01, 0x02,
        ];
        let json = key_json(spki).unwrap();
        assert_eq!(field(&json, "algorithm"), "unknown");
        assert_eq!(field(&json, "oid"), "1.2.840.10040.4.1");
    }

    #[test]
    fn rubbish_is_an_error_not_a_guess() {
        assert!(key_json(b"not a key at all").is_err());
        assert!(key_json(&[]).is_err());
        assert!(key_json(
            b"-----BEGIN PUBLIC KEY-----
zzzz
-----END PUBLIC KEY-----
"
        )
        .is_err());
    }
}

// ---------------------------------------------------------------------------
// The standards knowledgebase.
// ---------------------------------------------------------------------------

/// One requirement, as JSON.
///
/// `compliance` is a tagged object rather than a bare string because the three
/// cases carry different payloads, and flattening them would lose the reason a
/// requirement is not applicable — which is the part a reader actually needs.
pub fn requirement_json(doc: &Standard, r: &Requirement) -> Json {
    let compliance = match r.compliance {
        Compliance::Met { file, symbol } => Json::object([
            ("state", Json::str("met")),
            ("file", Json::str(file)),
            ("evidence", Json::str(symbol)),
        ]),
        Compliance::Partial { file, symbol, gap } => Json::object([
            ("state", Json::str("partial")),
            ("file", Json::str(file)),
            ("evidence", Json::str(symbol)),
            ("gap", Json::str(gap)),
        ]),
        Compliance::NotApplicable { why } => Json::object([
            ("state", Json::str("not-applicable")),
            ("reason", Json::str(why)),
        ]),
        Compliance::Unmet { why } => {
            Json::object([("state", Json::str("unmet")), ("reason", Json::str(why))])
        }
    };
    Json::object([
        ("id", Json::str(r.id)),
        ("standard", Json::str(doc.id)),
        ("section", Json::str(r.section)),
        ("obligation", Json::str(r.obligation.id())),
        ("mandatory", Json::Bool(r.obligation.is_mandatory())),
        ("statement", Json::str(r.statement)),
        ("rationale", Json::str(r.rationale)),
        (
            "appliesTo",
            Json::Array(r.applies_to.iter().map(|a| Json::str(*a)).collect()),
        ),
        ("compliance", compliance),
    ])
}

/// One document, as JSON.
pub fn standard_json(s: &Standard) -> Json {
    Json::object([
        ("id", Json::str(s.id)),
        ("title", Json::str(s.title)),
        ("body", Json::str(s.body.id())),
        ("scope", Json::str(s.scope.id())),
        ("year", Json::Number(s.year as f64)),
        ("status", Json::str(s.status.id())),
        ("current", Json::Bool(s.status.is_current())),
        (
            "supersededBy",
            Json::Array(s.superseded_by.iter().map(|x| Json::str(*x)).collect()),
        ),
        ("url", Json::str(s.url)),
        ("summary", Json::str(s.summary)),
        (
            "algorithms",
            Json::Array(s.algorithms().map(Json::str).collect()),
        ),
        (
            "requirements",
            Json::Array(
                s.requirements
                    .iter()
                    .map(|r| requirement_json(s, r))
                    .collect(),
            ),
        ),
    ])
}

/// Every document, optionally narrowed to those a given algorithm cites.
pub fn standards_json(algorithm: Option<&str>) -> Result<Json, String> {
    let docs: Vec<Json> = match algorithm {
        None => standards::STANDARDS.iter().map(standard_json).collect(),
        Some(id) => {
            if !ic_ontology::registry::REGISTRY.iter().any(|e| e.id == id) {
                return Err(format!("unknown algorithm '{id}'"));
            }
            standards::standards_for(id).map(standard_json).collect()
        }
    };
    Ok(Json::object([
        ("count", Json::Number(docs.len() as f64)),
        ("standards", Json::Array(docs)),
    ]))
}

/// Look one document up by its citation.
pub fn standard_lookup_json(id: &str) -> Result<Json, String> {
    standards::standard(id)
        .map(standard_json)
        .ok_or_else(|| format!("unknown standard '{id}'"))
}

/// Every requirement, optionally narrowed by compliance state or algorithm.
///
/// The counts come back alongside the list because the first question anyone
/// asks of a conformance view is "how much is outstanding", and making a caller
/// tally it themselves invites them to tally it differently.
pub fn requirements_json(state: Option<&str>, algorithm: Option<&str>) -> Result<Json, String> {
    if let Some(s) = state {
        if !["met", "partial", "unmet", "not-applicable"].contains(&s) {
            return Err(format!(
                "unknown compliance state '{s}'; try met, partial, unmet or not-applicable"
            ));
        }
    }
    let mut items = Vec::new();
    let (mut met, mut partial, mut unmet, mut na) = (0usize, 0usize, 0usize, 0usize);
    for (doc, r) in standards::requirements() {
        match r.compliance.id() {
            "met" => met += 1,
            "partial" => partial += 1,
            "unmet" => unmet += 1,
            _ => na += 1,
        }
        if let Some(s) = state {
            if r.compliance.id() != s {
                continue;
            }
        }
        if let Some(a) = algorithm {
            // An empty applies_to means the whole library, so it matches every
            // algorithm rather than none.
            if !r.applies_to.is_empty() && !r.applies_to.contains(&a) {
                continue;
            }
        }
        items.push(requirement_json(doc, r));
    }
    Ok(Json::object([
        ("count", Json::Number(items.len() as f64)),
        (
            "totals",
            Json::object([
                ("met", Json::Number(met as f64)),
                ("partial", Json::Number(partial as f64)),
                ("unmet", Json::Number(unmet as f64)),
                ("notApplicable", Json::Number(na as f64)),
            ]),
        ),
        ("requirements", Json::Array(items)),
    ]))
}

// ---------------------------------------------------------------------------
// Security frameworks: CWE, MITRE ATT&CK, CMMC 2.0.
// ---------------------------------------------------------------------------

/// One control, as JSON.
pub fn control_json(c: &Control) -> Json {
    let compliance = match c.compliance {
        Compliance::Met { file, symbol } => Json::object([
            ("state", Json::str("met")),
            ("file", Json::str(file)),
            ("evidence", Json::str(symbol)),
        ]),
        Compliance::Partial { file, symbol, gap } => Json::object([
            ("state", Json::str("partial")),
            ("file", Json::str(file)),
            ("evidence", Json::str(symbol)),
            ("gap", Json::str(gap)),
        ]),
        Compliance::NotApplicable { why } => Json::object([
            ("state", Json::str("not-applicable")),
            ("reason", Json::str(why)),
        ]),
        Compliance::Unmet { why } => {
            Json::object([("state", Json::str("unmet")), ("reason", Json::str(why))])
        }
    };
    Json::object([
        ("id", Json::str(c.id)),
        ("framework", Json::str(c.framework.id())),
        ("frameworkName", Json::str(c.framework.name())),
        ("title", Json::str(c.title)),
        ("description", Json::str(c.description)),
        ("bearing", Json::str(c.bearing)),
        (
            "algorithms",
            Json::Array(c.algorithms.iter().map(|a| Json::str(*a)).collect()),
        ),
        (
            "standards",
            Json::Array(c.standards.iter().map(|s| Json::str(*s)).collect()),
        ),
        ("compliance", compliance),
    ])
}

/// The name and number of the controls export's shape.
///
/// Another tool reads this export to build compliance evidence, so its shape
/// is a promise. Within one number, fields are only ever added: a reader that
/// ignores what it does not know keeps working. Removing or renaming a field,
/// or changing what one means, takes a new number. `docs/ONTOLOGY.md` lists
/// the fields, and a test fails if they change without this changing.
pub const CONTROLS_SCHEMA: &str = "ironcrypto-controls/1";

/// Controls, optionally narrowed by framework, algorithm or compliance state.
///
/// The totals come back alongside the list, and the `unmet` list is named
/// separately rather than left for a caller to filter out. A compliance view
/// whose gaps are one filter away from being missed is a compliance view that
/// will be quoted without them.
pub fn controls_json(
    framework: Option<&str>,
    algorithm: Option<&str>,
    state: Option<&str>,
) -> Result<Json, String> {
    let wanted = match framework {
        None => None,
        Some("cwe") => Some(Framework::Cwe),
        Some("attack") => Some(Framework::Attack),
        Some("cmmc") => Some(Framework::Cmmc),
        Some("sp800-53") => Some(Framework::Sp80053),
        Some(other) => {
            return Err(format!(
                "unknown framework '{other}'; try cwe, attack, cmmc or sp800-53"
            ))
        }
    };
    if let Some(s) = state {
        if !["met", "partial", "unmet", "not-applicable"].contains(&s) {
            return Err(format!(
                "unknown compliance state '{s}'; try met, partial, unmet or not-applicable"
            ));
        }
    }
    if let Some(a) = algorithm {
        if !ic_ontology::registry::REGISTRY.iter().any(|e| e.id == a) {
            return Err(format!("unknown algorithm '{a}'"));
        }
    }

    let mut items = Vec::new();
    let mut unmet = Vec::new();
    let (mut met, mut partial, mut n_unmet, mut na) = (0usize, 0usize, 0usize, 0usize);

    for c in frameworks::CONTROLS {
        if let Some(f) = wanted {
            if c.framework != f {
                continue;
            }
        }
        if let Some(a) = algorithm {
            if !c.algorithms.is_empty() && !c.algorithms.contains(&a) {
                continue;
            }
        }
        match c.compliance.id() {
            "met" => met += 1,
            "partial" => partial += 1,
            "unmet" => {
                n_unmet += 1;
                unmet.push(Json::str(c.id));
            }
            _ => na += 1,
        }
        if let Some(s) = state {
            if c.compliance.id() != s {
                continue;
            }
        }
        items.push(control_json(c));
    }

    Ok(Json::object([
        ("count", Json::Number(items.len() as f64)),
        (
            "totals",
            Json::object([
                ("met", Json::Number(met as f64)),
                ("partial", Json::Number(partial as f64)),
                ("unmet", Json::Number(n_unmet as f64)),
                ("notApplicable", Json::Number(na as f64)),
            ]),
        ),
        ("unmet", Json::Array(unmet)),
        ("schema", Json::str(CONTROLS_SCHEMA)),
        // The evidence pointers are checked at this version and are only
        // true for it, so a reader should record it with what it reads.
        ("version", Json::str(ironcrypto::VERSION)),
        ("cvePosture", Json::str(frameworks::cve_posture())),
        (
            "fipsValidated",
            Json::Bool(ic_ontology::runtime::has("fips-validated")),
        ),
        ("controls", Json::Array(items)),
    ]))
}

/// Look one control up by its framework identifier.
pub fn control_lookup_json(id: &str) -> Result<Json, String> {
    frameworks::control(id)
        .map(control_json)
        .ok_or_else(|| format!("unknown control '{id}'"))
}

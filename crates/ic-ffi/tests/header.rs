//! The hand-written declarations against the Rust that implements them.
//!
//! `include/ironcrypto_ffi.h` is written by hand, so nothing but this keeps
//! it true. Both files are parsed as text:
//!
//! - every `#define IC_*` in the header must be in `CONSTANTS` with the same
//!   value, and the reverse; and `CONSTANTS` must name every `pub const IC_*`
//!   in `src/lib.rs`, so a constant added there and nowhere else fails here;
//! - every function the header declares must be a `#[unsafe(no_mangle)]
//!   extern "C"` function in `src/lib.rs`, and the reverse, with the same
//!   parameter names, the same parameter types and the same return type,
//!   under a fixed mapping from Rust's types to C's.
//!
//! The Kotlin `external fun`s of the React Native module are held to the
//! JNI entry points in `src/jni.rs` the same way: names, argument types,
//! return types, and the package and class the symbol names encode.
//!
//! What this cannot check is a C compiler's reading of the header. That was
//! done when it was written (`clang -std=c99 -Wall -Wextra -pedantic
//! -Werror`, and as C++), and is recorded in `docs/FFI.md`.

use std::collections::BTreeMap;
use std::path::PathBuf;

fn crate_file(rel: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn repo_file(rel: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The text with `/* */` and `//` comments removed.
fn strip_c_comments(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(i) = rest.find("/*") {
        out.push_str(&rest[..i]);
        let end = rest[i..].find("*/").expect("unterminated comment") + i + 2;
        out.push(' ');
        rest = &rest[end..];
    }
    out.push_str(rest);
    out.lines()
        .map(|l| l.split("//").next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n")
}

fn squash(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// A C type in one spelling: single spaces, `*` attached to nothing.
fn c_type(t: &str) -> String {
    squash(&t.replace('*', " * "))
}

/// One function: return type, and parameters as (name, type).
#[derive(Debug, PartialEq)]
struct Sig {
    ret: String,
    params: Vec<(String, String)>,
}

fn header_constants(header: &str) -> BTreeMap<String, i64> {
    let mut out = BTreeMap::new();
    for line in strip_c_comments(header).lines() {
        let Some(rest) = line.trim().strip_prefix("#define ") else {
            continue;
        };
        let mut parts = rest.splitn(2, ' ');
        let name = parts.next().unwrap();
        if !name.starts_with("IC_") {
            continue;
        }
        let value = parts
            .next()
            .unwrap_or_else(|| panic!("{name} has no value"))
            .trim()
            .trim_start_matches('(')
            .trim_end_matches(')');
        let value: i64 = value
            .parse()
            .unwrap_or_else(|_| panic!("{name}: {value:?} is not an integer"));
        assert!(
            out.insert(name.to_string(), value).is_none(),
            "{name} twice"
        );
    }
    out
}

fn header_functions(header: &str) -> BTreeMap<String, Sig> {
    let text: String = strip_c_comments(header)
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .collect::<Vec<_>>()
        .join(" ");
    let mut out = BTreeMap::new();
    for stmt in text.split(';') {
        let stmt = squash(stmt);
        let stmt = stmt
            .trim_start_matches("extern \"C\" {")
            .trim_start_matches('}')
            .trim();
        let Some(open) = stmt.find('(') else {
            continue;
        };
        let head = &stmt[..open];
        let name_at = head
            .rfind(|c: char| !(c.is_alphanumeric() || c == '_'))
            .map_or(0, |i| i + 1);
        let name = &head[name_at..];
        if !name.starts_with("ic_") {
            continue;
        }
        let ret = c_type(&head[..name_at]);
        let inner = stmt[open + 1..].trim_end_matches(')');
        let params = if inner.trim() == "void" {
            Vec::new()
        } else {
            inner
                .split(',')
                .map(|p| {
                    let p = c_type(p);
                    let at = p.rfind(' ').expect("a parameter without a name");
                    (p[at + 1..].to_string(), p[..at].to_string())
                })
                .collect()
        };
        assert!(
            out.insert(name.to_string(), Sig { ret, params }).is_none(),
            "{name} declared twice"
        );
    }
    out
}

/// A Rust type at the boundary, spelt as the header must spell it.
fn rust_to_c(t: &str) -> String {
    let c = match squash(t).as_str() {
        "*const u8" => "const uint8_t *",
        "*mut u8" => "uint8_t *",
        "*mut usize" => "size_t *",
        "*const c_char" => "const char *",
        "usize" => "size_t",
        "u32" => "uint32_t",
        "i32" => "int32_t",
        "" => "void",
        other => panic!("no C spelling for the Rust type {other:?}"),
    };
    c_type(c)
}

/// The `#[unsafe(no_mangle)] pub [unsafe] extern "C" fn` items of a file.
fn rust_functions(src: &str) -> BTreeMap<String, Sig> {
    let mut out = BTreeMap::new();
    let mut rest = src;
    while let Some(i) = rest.find("#[unsafe(no_mangle)]") {
        rest = &rest[i + 1..];
        let fn_at = rest
            .find("extern \"C\" fn ")
            .expect("no_mangle without a function");
        let after = &rest[fn_at + "extern \"C\" fn ".len()..];
        let open = after.find('(').unwrap();
        let name = after[..open].trim().to_string();
        let close = after.find(')').unwrap();
        let params = after[open + 1..close]
            .split(',')
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(|p| {
                let (n, t) = p.split_once(':').expect("a parameter without a type");
                (n.trim().to_string(), rust_to_c(t))
            })
            .collect();
        let tail = &after[close + 1..];
        let body = tail.find('{').unwrap();
        let ret = rust_to_c(tail[..body].trim().trim_start_matches("->"));
        assert!(
            out.insert(name.clone(), Sig { ret, params }).is_none(),
            "{name} twice"
        );
    }
    out
}

#[test]
fn every_header_constant_is_the_rust_constant() {
    let header = header_constants(&crate_file("include/ironcrypto_ffi.h"));
    let rust: BTreeMap<String, i64> = ironcrypto_ffi::CONSTANTS
        .iter()
        .map(|&(n, v)| (n.to_string(), v))
        .collect();
    assert_eq!(rust.len(), ironcrypto_ffi::CONSTANTS.len(), "a name twice");
    assert_eq!(header, rust, "the header's constants and lib.rs disagree");

    // And the table names every IC_ constant lib.rs declares.
    let src = crate_file("src/lib.rs");
    let declared: Vec<String> = src
        .lines()
        .filter_map(|l| l.trim().strip_prefix("pub const IC_"))
        .map(|l| format!("IC_{}", l.split(':').next().unwrap()))
        .collect();
    for name in &declared {
        assert!(rust.contains_key(name), "{name} is not in CONSTANTS");
    }
    assert_eq!(declared.len(), rust.len());
    assert!(rust.len() >= 30, "only {} constants", rust.len());
}

#[test]
fn every_header_function_is_the_rust_function() {
    let header = header_functions(&crate_file("include/ironcrypto_ffi.h"));
    let rust = rust_functions(&crate_file("src/lib.rs"));
    let names = |m: &BTreeMap<String, Sig>| m.keys().cloned().collect::<Vec<_>>();
    assert_eq!(
        names(&header),
        names(&rust),
        "the header and lib.rs declare different functions"
    );
    for (name, sig) in &rust {
        assert_eq!(
            &header[name], sig,
            "{name}: the header disagrees with lib.rs"
        );
    }
    assert_eq!(
        rust.len(),
        20,
        "the function count changed: update this test deliberately"
    );
}

/// The parser above must see a disagreement, or the test is decoration.
#[test]
fn the_comparison_notices_a_changed_declaration() {
    let header = crate_file("include/ironcrypto_ffi.h");
    let rust = rust_functions(&crate_file("src/lib.rs"));

    let swapped = header.replace(
        "int32_t ic_p384_sign(const uint8_t *scalar, size_t scalar_len,",
        "int32_t ic_p384_sign(const uint8_t *scalar, uint32_t scalar_len,",
    );
    assert_ne!(swapped, header);
    assert_ne!(
        header_functions(&swapped)["ic_p384_sign"],
        rust["ic_p384_sign"]
    );

    let renamed = header.replace("ic_composite_verify(", "ic_composite_check(");
    assert!(!header_functions(&renamed).contains_key("ic_composite_verify"));

    let moved = header.replace(
        "#define IC_P384_SIGNATURE_LEN 96",
        "#define IC_P384_SIGNATURE_LEN 104",
    );
    assert_eq!(header_constants(&moved)["IC_P384_SIGNATURE_LEN"], 104);
}

/// The Kotlin `external fun`s: name, then (argument types, return type).
fn kotlin_externals(src: &str) -> BTreeMap<String, (Vec<String>, String)> {
    let mut out = BTreeMap::new();
    let text = squash(src);
    let mut rest = text.as_str();
    while let Some(i) = rest.find("external fun ") {
        rest = &rest[i + "external fun ".len()..];
        let open = rest.find('(').unwrap();
        let name = rest[..open].trim().to_string();
        let close = rest.find(')').unwrap();
        let args = rest[open + 1..close]
            .split(',')
            .map(str::trim)
            .filter(|a| !a.is_empty())
            .map(|a| {
                let t = a
                    .split_once(':')
                    .expect("a Kotlin parameter without a type")
                    .1;
                match t.trim() {
                    "ByteArray?" | "ByteArray" => "jbyteArray".to_string(),
                    "Int" => "jint".to_string(),
                    other => panic!("{name}: no JNI type for {other:?}"),
                }
            })
            .collect();
        let after = rest[close + 1..].trim_start();
        let ret = after
            .strip_prefix(':')
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap();
        let ret = match ret {
            "Int" => "jint",
            "String?" => "jstring",
            other => panic!("{name}: no JNI type for the return {other:?}"),
        };
        out.insert(name, (args, ret.to_string()));
    }
    out
}

/// The JNI entry points of `src/jni.rs`, keyed by their Java method name.
fn jni_entries(src: &str) -> BTreeMap<String, (Vec<String>, String)> {
    let mut out = BTreeMap::new();
    let mut rest = src;
    while let Some(i) = rest.find("#[unsafe(export_name = entry!(") {
        rest = &rest[i + "#[unsafe(export_name = entry!(".len()..];
        let name = rest[..rest.find(')').unwrap()].to_string();
        let fn_at = rest.find("extern \"C\" fn ").unwrap();
        let after = &rest[fn_at..];
        let open = after.find('(').unwrap();
        let close = after.find(')').unwrap();
        let params: Vec<String> = after[open + 1..close]
            .split(',')
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(|p| p.split_once(':').unwrap().1.trim().to_string())
            .collect();
        assert_eq!(
            params[..2],
            ["*mut JNIEnv", "jobject"],
            "{name}: env and this"
        );
        let tail = &after[close + 1..];
        let ret = tail[..tail.find('{').unwrap()]
            .trim()
            .trim_start_matches("->")
            .trim()
            .to_string();
        out.insert(name, (params[2..].to_vec(), ret));
    }
    out
}

#[test]
fn every_kotlin_external_is_a_jni_entry_point() {
    const KT: &str =
        "bindings/react-native/android/src/main/java/ai/nervosys/ironcrypto/IronCryptoNative.kt";
    let kotlin_src = repo_file(KT);
    let jni_src = crate_file("src/jni.rs");

    // The symbol prefix names the package and the object.
    assert!(kotlin_src.contains("package ai.nervosys.ironcrypto\n"));
    assert!(kotlin_src.contains("object IronCryptoNative"));
    assert!(jni_src.contains("\"Java_ai_nervosys_ironcrypto_IronCryptoNative_\""));
    // An underscore in a method name would need JNI's `_1` escape.
    let kotlin = kotlin_externals(&kotlin_src);
    let rust = jni_entries(&jni_src);
    assert!(kotlin.keys().all(|n| !n.contains('_')));

    let names = |m: &BTreeMap<String, (Vec<String>, String)>| m.keys().cloned().collect::<Vec<_>>();
    assert_eq!(names(&kotlin), names(&rust), "Kotlin and jni.rs disagree");
    for (name, sig) in &kotlin {
        assert_eq!(&rust[name], sig, "{name}: Kotlin and jni.rs disagree");
    }
    assert_eq!(
        rust.len(),
        19,
        "the entry-point count changed: update this test deliberately"
    );
}

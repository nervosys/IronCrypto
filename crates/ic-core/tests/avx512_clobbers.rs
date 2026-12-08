//! No inline assembly that writes an AVX-512 register undeclared can be
//! inlined.
//!
//! At this workspace's minimum Rust (1.87) an `asm!` block can declare
//! `zmm16`..`zmm31` and the mask registers clobbered only where the build
//! enables AVX-512F, so in every other build the blocks that use them write
//! them undeclared. That is sound only in a function compiled without the
//! feature and never inlined: inlined into a caller that has it (a
//! `#[target_feature(enable = "avx512f")]` function on a newer Rust, or any
//! caller under LTO), the block would destroy registers that caller's
//! allocator may be using. `ic_core::vregs`' module documentation has the
//! argument and the ABI citations; docs/CONSTANT_TIME.md, "AVX-512 writes the
//! compiler was not told about", the history.
//!
//! What it checks, in every `.rs` file under a crate's `src/`:
//!
//! 1. Each `asm!` invocation whose template names `xmm16`..`xmm31` (or the
//!    `ymm` or `zmm` of one) or a mask register `k0`..`k7`, and does not
//!    itself declare every one of them as an explicit-register operand, is an
//!    undeclared site. A block written once inside a `macro_rules!` whose
//!    declarations arrive through the macro's arguments counts as undeclared:
//!    the invocation without them is.
//! 2. The function that encloses an undeclared site is `#[inline(never)]`,
//!    is not also marked `#[inline]` or `#[inline(always)]`, and is not
//!    generic.
//! 3. The undeclared sites are exactly [`SITES`]: a new one fails here until
//!    it is listed (and checked by hand for the rest of the argument: that its
//!    crate never enables AVX-512F on that function), and a listed one that is
//!    gone fails too, so the list does not rot.
//!
//! It is a text scan. A template built by a macro defined outside the
//! `asm!` (`concat!` of literals inside it is read) would get past it, as
//! would a register named through an operand placeholder.

use std::path::{Path, PathBuf};

/// Every function whose inline assembly writes an AVX-512 register it does
/// not declare, by file and name, with why that is sound.
const SITES: &[(&str, &str, &str)] = &[
    (
        "crates/ic-core/src/vregs.rs",
        "clear_avx512_undeclared",
        "the vector-register clear's zmm16-31 and k1-k7, without AVX-512F in the build",
    ),
    (
        "crates/ic-core/src/vregs.rs",
        "residue_after",
        "the test probe that zeroes and reads every vector and mask register",
    ),
    (
        "crates/ic-core/src/vregs.rs",
        "dirty_avx512",
        "test code: puts a pattern in zmm16-31 and k1-k7",
    ),
    (
        "crates/ic-core/src/vregs.rs",
        "plant_zmm22",
        "test code: puts a value in zmm22 alone",
    ),
    (
        "crates/ic-hash/src/sha3/zmm.rs",
        "permute_x8",
        "eight-state Keccak on zmm0-30",
    ),
    (
        "crates/ic-hash/src/sha3/zmm.rs",
        "permute_x4",
        "four-state Keccak on ymm0-30",
    ),
    (
        "crates/ic-mlkem/src/avx512.rs",
        "rej_uniform",
        "SampleNTT's rejection step, masks in k1-k4",
    ),
    (
        "crates/ic-rsa/src/uint/ifma.rs",
        "amm4",
        "the 1536-bit Montgomery kernel, a and the modulus in zmm16-23",
    ),
    (
        "crates/ic-rsa/src/uint/ifma.rs",
        "amm5",
        "the 2048-bit Montgomery kernel, a and the modulus in zmm16-25",
    ),
    (
        "crates/ic-rsa/src/uint/ifma.rs",
        "amm3x2",
        "the dual 1024-bit Montgomery kernel, both halves' operands in zmm16-27",
    ),
    (
        "crates/ic-rsa/src/uint/ifma.rs",
        "clear_vregs_upper",
        "the clear after an IFMA exponentiation, zmm16-27",
    ),
    (
        "crates/ic-rsa/src/uint/ifma.rs",
        "amm4x2",
        "the dual 1536-bit Montgomery kernel, both halves' operands in zmm16-31",
    ),
    (
        "crates/ic-rsa/src/uint/ifma.rs",
        "amm5x2",
        "the dual 2048-bit Montgomery kernel, both halves' operands in zmm12-31, a mask in k1",
    ),
    (
        "crates/ic-rsa/src/uint/ifma.rs",
        "clear_vregs_dual",
        "the clear after the dual exponentiation at 1536 and 2048 bits, zmm16-31 and k1",
    ),
];

fn workspace_root() -> PathBuf {
    let mut here = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for _ in 0..4 {
        if here.join("Cargo.toml").is_file() && here.join("crates").is_dir() {
            return here;
        }
        if !here.pop() {
            break;
        }
    }
    panic!("could not find the workspace root");
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// Every `.rs` file under a crate's `src/`, as `(relative path, text)`.
fn sources(root: &Path) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let crates = std::fs::read_dir(root.join("crates")).expect("crates/ is readable");
    for krate in crates.flatten() {
        let mut files = Vec::new();
        rust_files(&krate.path().join("src"), &mut files);
        for file in files {
            let rel = file
                .strip_prefix(root)
                .unwrap_or(&file)
                .to_string_lossy()
                .replace('\\', "/");
            let text = std::fs::read_to_string(&file).expect("readable source");
            out.push((rel, text));
        }
    }
    out.sort();
    out
}

fn is_ident(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// One source file read two ways, index for index: `code` with comments,
/// strings and character literals blanked (for braces and keywords), and the
/// string literals as `(start, end, contents)`, `start` at the opening quote.
struct Scanned {
    code: Vec<char>,
    strings: Vec<(usize, usize, String)>,
}

fn scan(text: &str) -> Scanned {
    let s: Vec<char> = text.chars().collect();
    let mut code = s.clone();
    let mut strings = Vec::new();
    let blank = |code: &mut Vec<char>, from: usize, to: usize| {
        for c in &mut code[from..to] {
            if *c != '\n' {
                *c = ' ';
            }
        }
    };
    let mut i = 0;
    while i < s.len() {
        let c = s[i];
        let next = s.get(i + 1).copied();
        if c == '/' && next == Some('/') {
            let start = i;
            while i < s.len() && s[i] != '\n' {
                i += 1;
            }
            blank(&mut code, start, i);
        } else if c == '/' && next == Some('*') {
            let start = i;
            let mut depth = 0;
            while i < s.len() {
                if s[i] == '/' && s.get(i + 1) == Some(&'*') {
                    depth += 1;
                    i += 2;
                } else if s[i] == '*' && s.get(i + 1) == Some(&'/') {
                    depth -= 1;
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    i += 1;
                }
            }
            blank(&mut code, start, i);
        } else if c == 'r'
            && (next == Some('"') || next == Some('#'))
            && (i == 0
                || !is_ident(s[i - 1])
                || (s[i - 1] == 'b' && (i < 2 || !is_ident(s[i - 2]))))
        {
            // A raw string: r"..", r#".."#.
            let start = i;
            let mut j = i + 1;
            let mut hashes = 0;
            while s.get(j) == Some(&'#') {
                hashes += 1;
                j += 1;
            }
            if s.get(j) != Some(&'"') {
                i += 1;
                continue;
            }
            let open = j;
            j += 1;
            let body_start = j;
            loop {
                if j >= s.len() {
                    break;
                }
                if s[j] == '"' && (0..hashes).all(|h| s.get(j + 1 + h) == Some(&'#')) {
                    break;
                }
                j += 1;
            }
            strings.push((open, j, s[body_start..j.min(s.len())].iter().collect()));
            i = (j + 1 + hashes).min(s.len());
            blank(&mut code, start, i);
        } else if c == '"' {
            let start = i;
            i += 1;
            while i < s.len() && s[i] != '"' {
                i += if s[i] == '\\' { 2 } else { 1 };
            }
            strings.push((start, i, s[start + 1..i.min(s.len())].iter().collect()));
            i = (i + 1).min(s.len());
            blank(&mut code, start, i);
        } else if c == '\'' {
            // A character literal, not a lifetime: 'x' or an escape.
            let end = if next == Some('\\') {
                s[i + 2..]
                    .iter()
                    .position(|&d| d == '\'')
                    .map(|p| i + 2 + p)
            } else if s.get(i + 2) == Some(&'\'') {
                Some(i + 2)
            } else {
                None
            };
            match end {
                Some(e) => {
                    blank(&mut code, i, e + 1);
                    i = e + 1;
                }
                None => i += 1,
            }
        } else {
            i += 1;
        }
    }
    Scanned { code, strings }
}

/// For each `(` and `{` in `code`, the index of the bracket that closes it
/// (`usize::MAX` for any other character or one left open).
fn closers(code: &[char]) -> Vec<usize> {
    let mut out = vec![usize::MAX; code.len()];
    let mut open: Vec<usize> = Vec::new();
    for (k, &c) in code.iter().enumerate() {
        match c {
            '(' | '{' | '[' => open.push(k),
            ')' | '}' | ']' => {
                if let Some(o) = open.pop() {
                    out[o] = k;
                }
            }
            _ => {}
        }
    }
    out
}

fn word_at(code: &[char], at: usize, word: &str) -> bool {
    let w: Vec<char> = word.chars().collect();
    code.len() >= at + w.len()
        && code[at..at + w.len()] == w[..]
        && (at == 0 || !is_ident(code[at - 1]))
        && code.get(at + w.len()).is_none_or(|&c| !is_ident(c))
}

/// An AVX-512-only register a name denotes: `v16`..`v31` for the `xmm`,
/// `ymm` or `zmm` of 16 to 31, `k0`..`k7` for a mask register.
fn wide_register(name: &str) -> Option<String> {
    let lower = name.to_ascii_lowercase();
    if let Some(n) = lower.strip_prefix('k') {
        return matches!(n, "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7").then(|| lower.clone());
    }
    for prefix in ["xmm", "ymm", "zmm"] {
        if let Some(n) = lower.strip_prefix(prefix) {
            if let Ok(n) = n.parse::<u8>() {
                if (16..32).contains(&n) && n.to_string() == lower[3..] {
                    return Some(format!("v{n}"));
                }
            }
        }
    }
    None
}

/// The AVX-512-only registers an `asm!` template names: placeholders
/// (`{name}`, `{0:e}`) dropped, escaped braces (`{{k1}}`) kept as text.
fn template_registers(template: &str) -> Vec<String> {
    let t = template.replace("{{", "(").replace("}}", ")");
    let mut plain = String::new();
    let mut depth = 0;
    for c in t.chars() {
        match c {
            '{' => depth += 1,
            '}' => depth -= 1,
            _ if depth == 0 => plain.push(c),
            _ => {}
        }
    }
    plain
        .split(|c: char| !is_ident(c))
        .filter_map(wide_register)
        .collect()
}

/// One `asm!` invocation that names an AVX-512 register it does not declare.
#[derive(Debug)]
struct Site {
    file: String,
    line: usize,
    function: Option<String>,
    attributes: String,
    generic: bool,
    undeclared: Vec<String>,
}

fn undeclared_sites(file: &str, text: &str) -> Vec<Site> {
    let Scanned { code, strings } = scan(text);
    let close_of = closers(&code);
    let mut out = Vec::new();
    let mut i = 0;
    while i + 4 <= code.len() {
        if !(word_at(&code, i, "asm") && code.get(i + 3) == Some(&'!')) {
            i += 1;
            continue;
        }
        let mut open = i + 4;
        while code.get(open).is_some_and(|c| c.is_whitespace()) {
            open += 1;
        }
        if code.get(open) != Some(&'(') || close_of[open] == usize::MAX {
            i += 4;
            continue;
        }
        let close = close_of[open];
        let mut named = Vec::new();
        let mut declared = Vec::new();
        for (start, _, contents) in strings.iter().filter(|(s, _, _)| *s > open && *s < close) {
            // What comes before the literal: `out(` and its kin make it an
            // explicit register operand, `clobber_abi(` an ABI name.
            let before: String = code[open.max(start.saturating_sub(24))..*start]
                .iter()
                .collect();
            let before = before.trim_end();
            let operand = ["in(", "out(", "inout(", "lateout(", "inlateout("]
                .iter()
                .any(|k| {
                    before.ends_with(k)
                        && before[..before.len() - k.len()]
                            .chars()
                            .last()
                            .is_none_or(|c| !is_ident(c))
                });
            if operand {
                declared.extend(wide_register(contents));
            } else if !before.ends_with("clobber_abi(") {
                named.extend(template_registers(contents));
            }
        }
        let mut undeclared: Vec<String> = named
            .into_iter()
            .filter(|r| !declared.contains(r))
            .collect();
        undeclared.sort();
        undeclared.dedup();
        if !undeclared.is_empty() {
            let (function, attributes, generic) = enclosing_fn(&code, &close_of, i);
            out.push(Site {
                file: file.to_string(),
                line: code[..i].iter().filter(|&&c| c == '\n').count() + 1,
                function,
                attributes,
                generic,
                undeclared,
            });
        }
        i = close;
    }
    out
}

/// The innermost function whose body holds `at`: its name, the attributes
/// written before it (one string), and whether it has generic parameters.
fn enclosing_fn(code: &[char], close_of: &[usize], at: usize) -> (Option<String>, String, bool) {
    let mut best: Option<(usize, usize)> = None; // (fn keyword, body open)
    for k in 0..at {
        if !word_at(code, k, "fn") {
            continue;
        }
        // The body: the first `{` after the signature, outside its
        // parentheses; a `;` first means a declaration without one.
        let mut j = k + 2;
        let mut depth = 0i32;
        let mut body = None;
        while j < code.len() {
            match code[j] {
                '(' | '[' => depth += 1,
                ')' | ']' => depth -= 1,
                '{' if depth == 0 => {
                    body = Some(j);
                    break;
                }
                ';' if depth == 0 => break,
                _ => {}
            }
            j += 1;
        }
        let Some(b) = body else { continue };
        if b < at && close_of[b] != usize::MAX && close_of[b] > at {
            best = Some((k, b));
        }
    }
    let Some((k, _)) = best else {
        return (None, String::new(), false);
    };
    let mut j = k + 2;
    while code[j].is_whitespace() {
        j += 1;
    }
    let name_start = j;
    while is_ident(code[j]) {
        j += 1;
    }
    let name: String = code[name_start..j].iter().collect();
    let generic = code[j..].iter().find(|c| !c.is_whitespace()) == Some(&'<');
    // Attributes: back from `fn` to the end of the previous item or
    // statement.
    let mut a = k;
    while a > 0 && !matches!(code[a - 1], ';' | '{' | '}') {
        a -= 1;
    }
    // A `}` that closes an attribute's own braces is not expected; an
    // attribute's brackets hold no `;`, `{` or `}` in this workspace.
    let attributes: String = code[a..k].iter().collect();
    let attributes: String = attributes.split_whitespace().collect::<Vec<_>>().join(" ");
    (Some(name), attributes, generic)
}

#[test]
fn undeclared_avx512_writes_are_never_inlined() {
    let root = workspace_root();
    let mut sites = Vec::new();
    for (file, text) in sources(&root) {
        sites.extend(undeclared_sites(&file, &text));
    }
    let mut errors = Vec::new();
    let mut found: Vec<(String, String)> = Vec::new();
    for site in &sites {
        let Some(name) = &site.function else {
            errors.push(format!(
                "{}:{}: `asm!` naming {:?} undeclared outside any function",
                site.file, site.line, site.undeclared
            ));
            continue;
        };
        let compact: String = site
            .attributes
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        if !compact.contains("#[inline(never)]") {
            errors.push(format!(
                "{}:{}: `{name}` writes {:?} undeclared and is not #[inline(never)]",
                site.file, site.line, site.undeclared
            ));
        }
        if compact.contains("#[inline]") || compact.contains("#[inline(always)]") {
            errors.push(format!("{}: `{name}` is also marked inline", site.file));
        }
        if site.generic {
            errors.push(format!(
                "{}: `{name}` is generic: it would be compiled in its caller's crate",
                site.file
            ));
        }
        found.push((site.file.clone(), name.clone()));
    }
    found.sort();
    found.dedup();
    for (file, name, _) in SITES {
        if !found.iter().any(|(f, n)| f == file && n == name) {
            errors.push(format!(
                "SITES lists {file}: `{name}`, which no longer writes an AVX-512 register undeclared"
            ));
        }
    }
    for (file, name) in &found {
        if !SITES.iter().any(|(f, n, _)| f == file && n == name) {
            errors.push(format!(
                "{file}: `{name}` writes an AVX-512 register undeclared and is not in SITES"
            ));
        }
    }
    assert!(errors.is_empty(), "{}", errors.join("\n"));
}

/// The scan itself: a site is found, its declarations read, and its
/// function's attributes and generics seen.
#[test]
fn the_scan_reads_what_it_should() {
    let undeclared = concat!(
        "#[inline(never)]\nfn a() {\n    { asm",
        "!(\"vpxord zmm16, zmm16, zmm16\", \"kxorw k1, k1, k1\", \"mov {k2}, 1\", k2 = out(reg) _) }\n}\n"
    );
    let sites = undeclared_sites("x.rs", undeclared);
    assert_eq!(sites.len(), 1, "{sites:?}");
    assert_eq!(sites[0].function.as_deref(), Some("a"));
    assert_eq!(sites[0].undeclared, ["k1", "v16"]);
    assert!(sites[0].attributes.contains("#[inline(never)]"));
    assert!(!sites[0].generic);

    let declared = concat!(
        "#[inline(always)]\nfn b() {\n    { asm",
        "!(\"vpxord zmm16, zmm16, zmm16\", \"kxorw k1, k1, k1\", out(\"xmm16\") _, out(\"k1\") _) }\n}\n"
    );
    assert!(undeclared_sites("x.rs", declared).is_empty());

    // Escaped braces are a mask operand; a placeholder is not a register.
    let masked = concat!(
        "fn c<T>() {\n    // asm",
        "!(\"kxorw k3, k3, k3\") in a comment\n    asm",
        "!(\"vmovdqu8 zmm0 {{k5}} {{z}}, [{p}]\", \"{k6}\")\n}\n"
    );
    let sites = undeclared_sites("x.rs", masked);
    assert_eq!(sites.len(), 1, "{sites:?}");
    assert_eq!(sites[0].undeclared, ["k5"]);
    assert!(sites[0].generic);
    assert!(!sites[0].attributes.contains("inline"));
}

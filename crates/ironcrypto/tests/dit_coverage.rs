//! Every production call into an ARMv8 kernel runs with `PSTATE.DIT` held.
//!
//! The AES, `PMULL` GHASH and SHA-2 kernels for aarch64 are written on the
//! understanding that the caller has set Arm's data-independent timing mode:
//! IronProof proves the AES and SHA-2 probes constant time only with it set,
//! and the dispatchers take an `ic_core::dit::Guard` around each call
//! (docs/CONSTANT_TIME.md, "Arm's data-independent timing mode"). Nothing in
//! the type system makes a new call site take one, and a missing guard changes
//! no output, so no vector or differential test can see it. This reads the
//! source instead, as `api_hygiene.rs` does, and so runs on any host.
//!
//! What it checks:
//!
//! 1. Each kernel in [`KERNELS`] is still defined where the list says. A
//!    rename fails here rather than leaving the list naming nothing.
//! 2. Every call to one, in any crate's `src/` outside `#[cfg(test)]` code,
//!    sits in a block where a `let`-bound `dit::Guard::enter()` came earlier,
//!    in the same function: in that block or one enclosing it, so the guard is
//!    alive at the call. `let _ = Guard::enter()` drops the guard at once and
//!    counts as no guard. Each kernel must have at least one guarded call.
//! 3. A call without one is an error unless [`ALLOWED`] names the function
//!    and the kernel, with a reason. An entry that matches no unguarded call
//!    is an error too.
//! 4. A `use` that brings a kernel module in under another name, or imports
//!    from it, is an error unless [`ALIASES`] lists it with the call forms it
//!    creates, which are then matched inside the block that holds the `use`.
//! 5. Every file with aarch64 intrinsics, a NEON or SHA target feature, or
//!    `asm!` under an aarch64 `cfg` is in [`AARCH64_FILES`], so a new kernel
//!    (a NEON ML-KEM, say) fails until it is classified here.
//!
//! It is a text scan: comments and string literals are blanked first, then
//! braces are counted. A call through a function pointer, a macro that builds
//! the path, or a closure that runs after its guard has dropped would get
//! past it. It does not check that the guard does anything; `ic_core::dit`'s
//! own test does.

use std::path::{Path, PathBuf};

/// A kernel that runs instructions Arm lists as data-independent time only
/// under `PSTATE.DIT`, on secret data.
struct Kernel {
    /// The name the reports use.
    name: &'static str,
    /// The file that defines it, from the workspace root.
    defined_in: &'static str,
    /// Its definition in that file: the words before `fn`, and its name.
    /// Kept apart so that the text here is not itself a definition to
    /// scripts/check-safety-comments.py.
    definition: (&'static str, &'static str),
    /// What a call looks like through the module's own name.
    calls: &'static [&'static str],
    /// The secrets it handles and the listed instructions it runs on them.
    #[allow(dead_code)]
    why: &'static str,
}

const KERNELS: &[Kernel] = &[
    Kernel {
        name: "aes::aarch64::Keys::load",
        defined_in: "crates/ic-cipher/src/aes/aarch64.rs",
        definition: ("pub(crate) unsafe", "load"),
        calls: &["aarch64::Keys::load("],
        why: "the round keys, through LD1, and the decryption keys through AESIMC",
    },
    Kernel {
        name: "aes::aarch64::encrypt_block",
        defined_in: "crates/ic-cipher/src/aes/aarch64.rs",
        definition: ("pub(crate) unsafe", "encrypt_block"),
        calls: &["aarch64::encrypt_block("],
        why: "round keys and plaintext through AESE/AESMC and EOR",
    },
    Kernel {
        name: "aes::aarch64::decrypt_block",
        defined_in: "crates/ic-cipher/src/aes/aarch64.rs",
        definition: ("pub(crate) unsafe", "decrypt_block"),
        calls: &["aarch64::decrypt_block("],
        why: "round keys and plaintext through AESD/AESIMC and EOR",
    },
    Kernel {
        name: "aes::aarch64::encrypt_blocks",
        defined_in: "crates/ic-cipher/src/aes/aarch64.rs",
        definition: ("pub(crate) unsafe", "encrypt_blocks"),
        calls: &["aarch64::encrypt_blocks("],
        why: "round keys and plaintext, four blocks at a time, through AESE/AESMC",
    },
    Kernel {
        name: "pmull::mul",
        defined_in: "crates/ic-cipher/src/pmull.rs",
        definition: ("pub unsafe", "mul"),
        calls: &["pmull::mul("],
        why: "the GHASH key H and the accumulator through PMULL/PMULL2, EXT, EOR",
    },
    Kernel {
        name: "pmull::absorb8",
        defined_in: "crates/ic-cipher/src/pmull.rs",
        definition: ("pub unsafe", "absorb8"),
        calls: &["pmull::absorb8("],
        why: "powers of H and the accumulator through PMULL/PMULL2, EXT, EOR",
    },
    Kernel {
        name: "sha2::aarch64::compress256",
        defined_in: "crates/ic-hash/src/sha2/aarch64.rs",
        definition: ("pub(super) unsafe", "compress256"),
        calls: &["aarch64::compress256("],
        why: "HMAC/HKDF keys and messages through SHA256H/H2/SU0/SU1",
    },
    Kernel {
        name: "sha2::aarch64::compress512",
        defined_in: "crates/ic-hash/src/sha2/aarch64.rs",
        definition: ("pub(super) unsafe", "compress512"),
        calls: &["aarch64::compress512("],
        why: "HMAC/HKDF keys, Ed25519 nonces through SHA512H/H2/SU0/SU1",
    },
];

/// `(file, statement, [(call form, kernel name)])`.
type Alias = (
    &'static str,
    &'static str,
    &'static [(&'static str, &'static str)],
);

/// A `use` that names a kernel module some other way, and the calls it makes
/// possible: `(file, statement, [(call form, kernel name)])`. The statement
/// is matched with its whitespace removed.
const ALIASES: &[Alias] = &[
    (
        "crates/ic-cipher/src/gcm.rs",
        "usecrate::pmullasghash_hw;",
        &[
            ("ghash_hw::mul(", "pmull::mul"),
            ("ghash_hw::absorb8(", "pmull::absorb8"),
        ],
    ),
    (
        "crates/ic-cipher/src/ct_probes.rs",
        "usecrate::aes::aarch64::{selfasaes,Keys};",
        &[
            ("Keys::load(", "aes::aarch64::Keys::load"),
            ("aes::encrypt_block(", "aes::aarch64::encrypt_block"),
            ("aes::decrypt_block(", "aes::aarch64::decrypt_block"),
            ("aes::encrypt_blocks(", "aes::aarch64::encrypt_blocks"),
        ],
    ),
];

/// Why a probe goes without a guard: shared by every probe entry below.
const PROBE: &str = "a ct_probes wrapper, behind the off-by-default `ct-probes` feature and \
    #[doc(hidden)]: compiled for scripts/check-ct.py and IronProof to read, never called by the \
    library. IronProof's targets state DIT as the caller's precondition, and a guard here would \
    put the mode register's mrs/msr into the code they read";

/// Calls that go without a guard: `(file, function, kernel, reason)`.
const ALLOWED: &[(&str, &str, &str, &str)] = &[
    (
        "crates/ic-cipher/src/ct_probes.rs",
        "aes256_armv8_load",
        "aes::aarch64::Keys::load",
        PROBE,
    ),
    (
        "crates/ic-cipher/src/ct_probes.rs",
        "aes256_armv8_encrypt",
        "aes::aarch64::encrypt_block",
        PROBE,
    ),
    (
        "crates/ic-cipher/src/ct_probes.rs",
        "aes256_armv8_decrypt",
        "aes::aarch64::decrypt_block",
        PROBE,
    ),
    (
        "crates/ic-cipher/src/ct_probes.rs",
        "aes256_armv8_encrypt4",
        "aes::aarch64::encrypt_blocks",
        PROBE,
    ),
    (
        "crates/ic-cipher/src/ct_probes.rs",
        "ghash_pmull_mul",
        "pmull::mul",
        PROBE,
    ),
    (
        "crates/ic-cipher/src/ct_probes.rs",
        "ghash_pmull_absorb8",
        "pmull::absorb8",
        PROBE,
    ),
    (
        "crates/ic-hash/src/sha2.rs",
        "sha256_armv8_compress",
        "sha2::aarch64::compress256",
        PROBE,
    ),
    (
        "crates/ic-hash/src/sha2.rs",
        "sha512_armv8_compress",
        "sha2::aarch64::compress512",
        PROBE,
    ),
];

/// Every file with aarch64 intrinsics, a NEON or SHA target feature, or
/// `asm!` beside an aarch64 `cfg`, and why it is or is not a kernel above.
const AARCH64_FILES: &[(&str, &str)] = &[
    ("crates/ic-cipher/src/aes/aarch64.rs", "kernel: AES"),
    ("crates/ic-cipher/src/pmull.rs", "kernel: GHASH"),
    (
        "crates/ic-hash/src/sha2/aarch64.rs",
        "kernel: SHA-256, SHA-512",
    ),
    (
        "crates/ic-cipher/src/ct_probes.rs",
        "probe wrappers; their calls are in ALLOWED",
    ),
    (
        "crates/ic-hash/src/sha2.rs",
        "the dispatcher, and probe wrappers whose calls are in ALLOWED",
    ),
    (
        "crates/ic-core/src/dit.rs",
        "the mode register itself: mrs/msr of DIT, no secret",
    ),
    (
        "crates/ic-core/src/ct/barrier.rs",
        "value_barrier: an empty asm! that emits no instruction",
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

/// The source with comments, string literals and character literals turned
/// to spaces, newlines kept, so that braces count and lines number as before.
fn code_only(text: &str) -> String {
    let s: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let blank = |out: &mut String, c: char| out.push(if c == '\n' { '\n' } else { ' ' });
    let mut i = 0;
    while i < s.len() {
        let c = s[i];
        let next = s.get(i + 1).copied();
        // A raw string may follow `b`, as in br"..".
        let prev_ident =
            i > 0 && is_ident(s[i - 1]) && !(s[i - 1] == 'b' && (i < 2 || !is_ident(s[i - 2])));
        if c == '/' && next == Some('/') {
            while i < s.len() && s[i] != '\n' {
                blank(&mut out, s[i]);
                i += 1;
            }
        } else if c == '/' && next == Some('*') {
            let mut depth = 0;
            while i < s.len() {
                if s[i] == '/' && s.get(i + 1) == Some(&'*') {
                    depth += 1;
                    blank(&mut out, s[i]);
                    blank(&mut out, s[i + 1]);
                    i += 2;
                } else if s[i] == '*' && s.get(i + 1) == Some(&'/') {
                    depth -= 1;
                    blank(&mut out, s[i]);
                    blank(&mut out, s[i + 1]);
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    blank(&mut out, s[i]);
                    i += 1;
                }
            }
        } else if c == 'r' && !prev_ident && matches!(next, Some('"') | Some('#')) && {
            let mut j = i + 1;
            while s.get(j) == Some(&'#') {
                j += 1;
            }
            s.get(j) == Some(&'"')
        } {
            // A raw string: r"..." or r#"..."#.
            let mut hashes = 0;
            out.push(' ');
            i += 1;
            while s[i] == '#' {
                hashes += 1;
                out.push(' ');
                i += 1;
            }
            out.push(' ');
            i += 1;
            while i < s.len() {
                if s[i] == '"' && (1..=hashes).all(|k| s.get(i + k) == Some(&'#')) {
                    for _ in 0..=hashes {
                        out.push(' ');
                    }
                    i += hashes + 1;
                    break;
                }
                blank(&mut out, s[i]);
                i += 1;
            }
        } else if c == '"' {
            out.push(' ');
            i += 1;
            while i < s.len() && s[i] != '"' {
                if s[i] == '\\' {
                    blank(&mut out, s[i]);
                    i += 1;
                }
                if i < s.len() {
                    blank(&mut out, s[i]);
                    i += 1;
                }
            }
            out.push(' ');
            i += 1;
        } else if c == '\'' && next == Some('\\') {
            // An escaped character literal, '\n', '\\', '\'' or '\u{..}': the
            // quote, the backslash and the character after it, then on to the
            // closing quote.
            out.push_str("   ");
            i += 3;
            while i < s.len() && s[i] != '\'' {
                blank(&mut out, s[i]);
                i += 1;
            }
            out.push(' ');
            i += 1;
        } else if c == '\'' && s.get(i + 2) == Some(&'\'') {
            // A one-character literal such as '{'; a lifetime has no closing quote.
            out.push_str("   ");
            i += 3;
        } else {
            out.push(c);
            i += 1;
        }
    }
    out
}

/// Whether an attribute line makes the item after it test-only.
fn is_test_attribute(line: &str, next: Option<&str>) -> bool {
    let line = line.trim();
    line == "#[test]"
        || line == "#[cfg(test)]"
        || line.starts_with("#[cfg(all(test,")
        || (line == "#[cfg(all(" && next.is_some_and(|n| n.trim().starts_with("test,")))
}

enum Kind {
    Fn(String),
    Other,
}

struct Block {
    kind: Kind,
    test: bool,
    guarded: bool,
    /// Call forms an alias `use` in this block makes possible.
    forms: Vec<(String, String)>,
}

/// One call to a kernel.
struct Site {
    file: String,
    line: usize,
    function: String,
    kernel: String,
    guarded: bool,
}

/// What one file holds: its calls, the alias statements it has, and the
/// `use` statements that name a kernel module in a way not listed.
#[derive(Default)]
struct Scan {
    sites: Vec<Site>,
    aliases_seen: Vec<String>,
    unlisted_uses: Vec<String>,
    dropped_guards: Vec<String>,
}

/// Whether a `use` statement, whitespace removed, reaches into a kernel
/// module; and whether it does so by its own name and nothing more.
fn kernel_use(stmt: &str) -> Option<bool> {
    let mentions_pmull = stmt.contains("pmull");
    let mentions_aarch64 = stmt
        .match_indices("aarch64")
        .any(|(i, _)| !stmt[..i].ends_with("arch::") && !stmt[..i].ends_with('_'));
    if !(mentions_pmull || mentions_aarch64) {
        return None;
    }
    let plain = (stmt.ends_with("::pmull;") || stmt.ends_with("::aarch64;"))
        && !stmt.contains("as")
        && !stmt.contains('{')
        && !stmt.contains('*');
    Some(plain)
}

fn scan_file(file: &str, text: &str) -> Scan {
    let code = code_only(text);
    let lines: Vec<&str> = code.lines().collect();
    let mut scan = Scan::default();
    // The file's own scope, which holds its top-level aliases.
    let mut stack: Vec<Block> = vec![Block {
        kind: Kind::Other,
        test: false,
        guarded: false,
        forms: Vec::new(),
    }];
    // Parentheses and brackets open, so that `;` inside `[u8; 16]` does not
    // end an item.
    let mut nest = 0i32;
    // A `fn` seen whose body has not opened, and the nesting it was seen at.
    let mut pending_fn: Option<(String, i32)> = None;
    let mut pending_test = false;
    // A `use` statement being gathered across lines.
    let mut using: Option<String> = None;
    // Each kernel's call forms through its module's own name.
    let base: Vec<(String, String)> = KERNELS
        .iter()
        .flat_map(|k| k.calls.iter().map(|f| (f.to_string(), k.name.to_string())))
        .collect();

    for (n, line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        if is_test_attribute(trimmed, lines.get(n + 1).copied()) {
            pending_test = true;
        }
        let starts_use = ["use ", "pub use ", "pub(crate) use ", "pub(super) use "]
            .iter()
            .any(|p| trimmed.starts_with(p));
        if starts_use {
            using = Some(String::new());
        }
        if let Some(stmt) = using.as_mut() {
            stmt.extend(line.chars().filter(|c| !c.is_whitespace()));
        }

        let in_test = stack.iter().any(|b| b.test);
        let mut prev = ' ';
        for (i, c) in line.char_indices() {
            let at_word = !is_ident(prev);
            prev = c;
            if at_word && !in_test && using.is_none() && (c.is_alphabetic() || c == '_') {
                let rest = &line[i..];
                let forms = base.iter().chain(stack.iter().flat_map(|b| b.forms.iter()));
                for (form, kernel) in forms {
                    if rest.starts_with(form.as_str()) {
                        let mut function = String::from("(no function)");
                        let mut guarded = false;
                        for b in stack.iter().rev() {
                            guarded |= b.guarded;
                            if let Kind::Fn(name) = &b.kind {
                                function = name.clone();
                                break;
                            }
                        }
                        scan.sites.push(Site {
                            file: file.to_string(),
                            line: n + 1,
                            function,
                            kernel: kernel.clone(),
                            guarded,
                        });
                    }
                }
                if rest.starts_with("dit::Guard::enter()") {
                    let binding = trimmed
                        .strip_prefix("let ")
                        .map(|b| b.trim_start_matches("mut "))
                        .and_then(|b| b.split(['=', ':']).next())
                        .map(str::trim);
                    match binding {
                        Some(name) if name != "_" && !name.is_empty() => {
                            if let Some(b) = stack.last_mut() {
                                b.guarded = true;
                            }
                        }
                        _ => scan.dropped_guards.push(format!("{file}:{}", n + 1)),
                    }
                }
                if let Some(after) = rest.strip_prefix("fn ") {
                    let name: String = after
                        .trim_start()
                        .chars()
                        .take_while(|&c| is_ident(c))
                        .collect();
                    if !name.is_empty() {
                        pending_fn = Some((name, nest));
                    }
                }
            }
            match c {
                '(' | '[' => nest += 1,
                ')' | ']' => nest -= 1,
                ';' => {
                    if pending_fn.as_ref().is_some_and(|(_, at)| *at == nest) {
                        pending_fn = None;
                    }
                    if nest == 0 {
                        pending_test = false;
                    }
                }
                '{' => {
                    let kind = match &pending_fn {
                        Some((name, at)) if *at == nest => {
                            let name = name.clone();
                            pending_fn = None;
                            Kind::Fn(name)
                        }
                        _ => Kind::Other,
                    };
                    stack.push(Block {
                        kind,
                        test: std::mem::take(&mut pending_test),
                        guarded: false,
                        forms: Vec::new(),
                    });
                }
                '}' => {
                    // Never the file's own scope, whatever an unbalanced
                    // brace in a macro does.
                    if stack.len() > 1 {
                        stack.pop();
                    }
                }
                _ => {}
            }
        }

        if let Some(stmt) = using.as_ref() {
            if stmt.ends_with(';') {
                let stmt = using.take().unwrap_or_default();
                if !stack.iter().any(|b| b.test) {
                    if let Some((_, _, forms)) =
                        ALIASES.iter().find(|(f, s, _)| *f == file && *s == stmt)
                    {
                        scan.aliases_seen.push(stmt.clone());
                        if let Some(b) = stack.last_mut() {
                            b.forms
                                .extend(forms.iter().map(|(f, k)| (f.to_string(), k.to_string())));
                        }
                    } else if kernel_use(&stmt) == Some(false) {
                        scan.unlisted_uses.push(format!("{file}:{} {stmt}", n + 1));
                    }
                }
            }
        }
    }
    scan
}

/// Whether a file has aarch64 intrinsics, a NEON or SHA target feature, or
/// `asm!` beside an aarch64 `cfg`, outside comments.
fn has_aarch64_code(text: &str) -> bool {
    let lines: Vec<&str> = text
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect();
    let intrinsics = lines
        .iter()
        .any(|l| l.contains("core::arch::aarch64") || l.contains("std::arch::aarch64"));
    let features = lines.iter().any(|l| {
        l.contains("#[target_feature(enable = \"")
            && ["neon", "sha2", "sha3", "sm4", "sve"]
                .iter()
                .any(|f| l.contains(f))
    });
    let asm = lines.iter().any(|l| l.contains("asm!"))
        && lines
            .iter()
            .any(|l| l.contains("target_arch = \"aarch64\""));
    intrinsics || features || asm
}

#[test]
fn every_armv8_kernel_call_runs_under_the_dit_guard() {
    let root = workspace_root();
    let files = sources(&root);
    assert!(files.len() > 100, "only {} source files found", files.len());

    let mut errors: Vec<String> = Vec::new();

    // 1. The kernels exist where the list says.
    for k in KERNELS {
        let text = std::fs::read_to_string(root.join(k.defined_in)).unwrap_or_default();
        let code = code_only(&text);
        let (qualifiers, name) = k.definition;
        let definition = format!("{qualifiers} fn {name}(");
        if !code.contains(&definition) {
            errors.push(format!(
                "kernel {} not found: `{definition}` is not in {}; update KERNELS",
                k.name, k.defined_in
            ));
        }
    }

    // 2-4. The calls, the aliases, and the guards.
    let mut sites = Vec::new();
    let mut aliases_seen = Vec::new();
    for (file, text) in &files {
        let scan = scan_file(file, text);
        sites.extend(scan.sites);
        aliases_seen.extend(scan.aliases_seen.into_iter().map(|s| (file.clone(), s)));
        for u in scan.unlisted_uses {
            errors.push(format!(
                "a `use` reaches a kernel module under another name, not in ALIASES: {u}"
            ));
        }
        for d in scan.dropped_guards {
            errors.push(format!(
                "dit::Guard::enter() not bound to a name, so dropped at once: {d}"
            ));
        }
    }
    for (file, stmt, _) in ALIASES {
        if !aliases_seen.iter().any(|(f, s)| f == file && s == stmt) {
            errors.push(format!("ALIASES entry not found: `{stmt}` in {file}"));
        }
    }

    let mut allowed_used = vec![false; ALLOWED.len()];
    for site in &sites {
        let allow = ALLOWED.iter().position(|(f, func, k, _)| {
            *f == site.file && *func == site.function && *k == site.kernel
        });
        match (site.guarded, allow) {
            (true, Some(_)) => errors.push(format!(
                "{}:{} in fn {} calls {} under a guard, but ALLOWED exempts it; remove the entry",
                site.file, site.line, site.function, site.kernel
            )),
            (true, None) => {}
            (false, Some(a)) => allowed_used[a] = true,
            (false, None) => errors.push(format!(
                "{}:{} in fn {} calls {} without ic_core::dit::Guard::enter() earlier in the function",
                site.file, site.line, site.function, site.kernel
            )),
        }
    }
    for (used, (file, func, kernel, _)) in allowed_used.iter().zip(ALLOWED) {
        if !used {
            errors.push(format!(
                "ALLOWED entry matches no unguarded call: {kernel} in fn {func}, {file}"
            ));
        }
    }
    for k in KERNELS {
        if !sites.iter().any(|s| s.kernel == k.name && s.guarded) {
            errors.push(format!(
                "no guarded call to {} found: the scan has lost it, or it has no caller",
                k.name
            ));
        }
    }

    // 5. Every aarch64 file is classified.
    for (file, text) in &files {
        if has_aarch64_code(text) && !AARCH64_FILES.iter().any(|(f, _)| f == file) {
            errors.push(format!(
                "{file} has aarch64 intrinsics, NEON/SHA target features or aarch64 asm!, \
                 and is not in AARCH64_FILES: classify it, and list its kernels in KERNELS"
            ));
        }
    }
    for (file, _) in AARCH64_FILES {
        let has = files.iter().any(|(f, t)| f == file && has_aarch64_code(t));
        if !has {
            errors.push(format!(
                "AARCH64_FILES entry {file} no longer has aarch64 code; remove or update it"
            ));
        }
    }

    assert!(
        errors.is_empty(),
        "DIT coverage:\n  {}",
        errors.join("\n  ")
    );
    // A scan that stopped matching would pass on nothing.
    let guarded = sites.iter().filter(|s| s.guarded).count();
    assert!(
        guarded >= KERNELS.len() && sites.len() >= guarded + ALLOWED.len(),
        "only {guarded} guarded and {} total kernel calls found",
        sites.len()
    );
}

/// The scanner against small sources whose answer is known, so that a
/// change to it that stops seeing a missing guard fails here.
#[test]
fn the_scanner_sees_what_it_should() {
    let f = "x.rs";
    let unguarded = "fn a() {\n    aarch64::compress256(h, d);\n}\n";
    let s = scan_file(f, unguarded);
    assert_eq!(s.sites.len(), 1);
    assert!(!s.sites[0].guarded);
    assert_eq!(s.sites[0].function, "a");

    let guarded = "fn a() {\n    let _dit = ic_core::dit::Guard::enter();\n    \
                   aarch64::compress256(h, d);\n}\n";
    assert!(scan_file(f, guarded).sites[0].guarded);

    // The guard's block closed before the call.
    let closed = "fn a() {\n    {\n        let _dit = dit::Guard::enter();\n    }\n    \
                  aarch64::compress256(h, d);\n}\n";
    assert!(!scan_file(f, closed).sites[0].guarded);

    // A guard in another function does not count.
    let other = "fn b() { let _dit = dit::Guard::enter(); }\nfn a(x: [u8; 2]) {\n    \
                 aarch64::compress256(h, d);\n}\n";
    let s = scan_file(f, other);
    assert!(!s.sites[0].guarded);
    assert_eq!(s.sites[0].function, "a");

    // A guard after the call does not count.
    let late = "fn a() {\n    aarch64::compress256(h, d);\n    \
                let _dit = dit::Guard::enter();\n}\n";
    assert!(!scan_file(f, late).sites[0].guarded);

    // `let _ =` drops the guard at once.
    let dropped = "fn a() {\n    let _ = dit::Guard::enter();\n}\n";
    assert_eq!(scan_file(f, dropped).dropped_guards.len(), 1);

    // MCDT's guard is not DIT's.
    let mcdt = "fn a() {\n    let _g = ic_core::mcdt::Guard::enter();\n    \
                aarch64::compress256(h, d);\n}\n";
    assert!(!scan_file(f, mcdt).sites[0].guarded);

    // Comments, strings and test modules are not calls.
    let ignored = "// aarch64::compress256(\nconst S: &str = \"aarch64::compress256(\";\n\
                   #[cfg(test)]\nmod tests {\n    fn t() { aarch64::compress256(h, d); }\n}\n";
    assert!(scan_file(f, ignored).sites.is_empty());

    // Character literals holding a backslash, a quote or a brace, and a raw
    // string holding a brace, leave the brace count alone: an extra `{`
    // counted would keep the closed block, and its guard, open at the call.
    let literals = r###"fn a() {
    {
        let _dit = dit::Guard::enter();
        let q = ['\\','{', '\'', '{', '\u{7b}'];
        let r = br#"{"#;
    }
    aarch64::compress256(h, d);
}
"###;
    let s = scan_file(f, literals);
    assert_eq!(s.sites.len(), 1);
    assert!(!s.sites[0].guarded);

    // A renaming `use` is reported unless listed.
    let alias = "use crate::pmull as fast;\nfn a() { fast::mul(x, h) }\n";
    assert_eq!(scan_file(f, alias).unlisted_uses.len(), 1);
    assert!(scan_file(f, "use crate::pmull;\n").unlisted_uses.is_empty());
}

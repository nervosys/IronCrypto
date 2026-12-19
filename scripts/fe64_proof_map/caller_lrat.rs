//! Replay every QF_BV assertion of the pinned IronProof fe64 caller or round
//! query archive through IronProof's CaDiCaL + LRAT checker.
//! Built as an example in a private copy of ironproof-cert. No runtime code.
use ironproof_cert::cert::{
    driver::{Cadical, CertOutcome, certify},
    smtlib::read_query,
};
use ironproof_core::term::{Node, Store, Tid};
use std::collections::HashSet;
use std::io::{self, Read};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

const CALLER_COUNT: usize = 266;
const ROUND_COUNT: usize = 1863;

struct Query {
    num: usize,
    stage: Option<String>,
    defs: String,
    assertions: Vec<String>,
}

fn collect_vars(store: &Store, root: Tid, out: &mut HashSet<Tid>, visited: &mut HashSet<Tid>) {
    let mut stack = vec![root];
    while let Some(tid) = stack.pop() {
        if !visited.insert(tid) {
            continue;
        }
        match store.node(tid) {
            Node::Var(..) => {
                out.insert(tid);
            }
            Node::App(_, args, _) => {
                for &c in args.iter() {
                    stack.push(c);
                }
            }
            Node::Const(..) => {}
        }
    }
}

/// Return the subset of hypotheses whose free variables are already contained
/// in the goal. Because every returned `Tid` comes verbatim from `terms`, an
/// LRAT refutation of `subset ∧ ¬goal` implies `(⋀ terms) ∧ ¬goal` is UNSAT.
fn relevant_subset(store: &Store, terms: &[Tid], goal: Tid) -> Vec<Tid> {
    let mut gvars = HashSet::new();
    let mut gvis = HashSet::new();
    collect_vars(store, goal, &mut gvars, &mut gvis);
    let mut out = Vec::new();
    for &t in terms {
        let mut hvars = HashSet::new();
        let mut hvis = HashSet::new();
        collect_vars(store, t, &mut hvars, &mut hvis);
        if !hvars.is_empty() && hvars.is_subset(&gvars) {
            out.push(t);
        }
    }
    out
}

fn certify_with_subset(
    store: &Store,
    terms: &[Tid],
    goal: Tid,
    cfg: &Cadical,
) -> (CertOutcome, bool) {
    let sub = relevant_subset(store, terms, goal);
    if !sub.is_empty() && sub.len() < terms.len() {
        let out = certify(store, &sub, goal, cfg);
        if matches!(out, CertOutcome::Checked(_)) {
            return (out, true);
        }
    }
    (certify(store, terms, goal, cfg), false)
}

fn parse_query_block(num: usize, stage: Option<String>, chunk: &str) -> Result<Query, String> {
    let mut lines = chunk.lines();
    if lines.next() != Some(num.to_string().as_str())
        || lines.next() != Some("(set-option :produce-models true)")
        || lines.next() != Some("(set-logic QF_BV)")
    {
        return Err(format!("bad query header at {num}"));
    }
    let mut defs = String::new();
    let mut assertions = Vec::new();
    let mut end = false;
    for line in lines {
        if end {
            if !line.is_empty() && !line.starts_with("(get-value ") {
                return Err(format!("unexpected trailing command in query {num}"));
            }
        } else if line.starts_with("(declare-fun ") || line.starts_with("(define-fun ") {
            defs.push_str(line);
            defs.push('\n');
        } else if let Some(expr) = line
            .strip_prefix("(assert ")
            .and_then(|s| s.strip_suffix(')'))
        {
            assertions.push(expr.to_string());
        } else if line == "(check-sat)" {
            end = true;
        } else {
            return Err(format!("unrecognized command in query {num}"));
        }
    }
    if !end || assertions.is_empty() {
        return Err(format!("incomplete query {num}"));
    }
    Ok(Query {
        num,
        stage,
        defs,
        assertions,
    })
}

fn parse_caller(text: &str) -> Result<Vec<Query>, String> {
    let mut queries = text.split(";; query ");
    if queries.next() != Some("") {
        return Err("unexpected prefix".into());
    }
    let mut out = Vec::with_capacity(CALLER_COUNT);
    for n in 1..=CALLER_COUNT {
        let chunk = queries.next().ok_or("missing query")?;
        out.push(parse_query_block(n, None, chunk)?);
    }
    if queries.next().is_some() {
        return Err("extra query".into());
    }
    Ok(out)
}

fn parse_round(text: &str) -> Result<Vec<Query>, String> {
    let bv_part = text
        .split(";; composition")
        .next()
        .ok_or("missing bv section")?;
    let mut stages = bv_part.split(";; stage ");
    if stages.next() != Some("") {
        return Err("unexpected round prefix".into());
    }
    let mut out = Vec::with_capacity(ROUND_COUNT);
    let mut n = 1usize;
    for raw_stage in stages {
        let (stage_name, rest) = raw_stage
            .split_once('\n')
            .ok_or("malformed stage header")?;
        let stage_name = stage_name.trim().to_string();
        if stage_name.is_empty() {
            return Err("empty stage name".into());
        }
        let mut qs = rest.split(";; query ");
        let leading = qs.next().unwrap_or("");
        if !leading.trim().is_empty() {
            return Err(format!("unexpected text before first query in {stage_name}"));
        }
        for chunk in qs {
            out.push(parse_query_block(n, Some(stage_name.clone()), chunk)?);
            n += 1;
        }
    }
    if out.len() != ROUND_COUNT {
        return Err(format!(
            "expected {ROUND_COUNT} round QF_BV queries, found {}",
            out.len()
        ));
    }
    Ok(out)
}

fn self_test_subset(cfg: &Cadical) -> Result<(), String> {
    // 1. Prunes an unrelated hypothesis and still certifies.
    let mut s = Store::new();
    let x = s.var("x", 8, false);
    let y = s.var("y", 8, false);
    let z = s.var("z", 8, false);
    let one = s.konst(8, 1);
    let two = s.konst(8, 2);
    let h_x = s.eq(x, one);
    let h_z = s.eq(z, two);
    let goal = s.eq(x, one);
    let (out, used_sub) = certify_with_subset(&s, &[h_x, h_z], goal, cfg);
    if !used_sub || !matches!(out, CertOutcome::Checked(_)) {
        return Err(format!("expected subset certification, got {out:?} (sub={used_sub})"));
    }

    // 2. Indirectly linked hypothesis (`x == y`, `y == 1` => `x == 1`): subset is
    // empty, falls back to full hypotheses and certifies.
    let h_xy = s.eq(x, y);
    let h_y1 = s.eq(y, one);
    let (out, used_sub) = certify_with_subset(&s, &[h_xy, h_y1], goal, cfg);
    if used_sub || !matches!(out, CertOutcome::Checked(_)) {
        return Err(format!("expected full fallback certification, got {out:?} (sub={used_sub})"));
    }

    // 3. Invalid goal (`x == 2` from `x == 1`) must NOT certify.
    let bad_goal = s.eq(x, two);
    let (out, _) = certify_with_subset(&s, &[h_x, h_z], bad_goal, cfg);
    if matches!(out, CertOutcome::Checked(_)) {
        return Err("invalid goal falsely certified".into());
    }
    Ok(())
}

fn replay(queries: &[Query], allow_subset: bool, workers: usize, cfg: &Cadical) -> Result<(), String> {
    let total = queries.len();
    let next_idx = AtomicUsize::new(0);
    let rows: Mutex<Vec<(usize, Option<String>, Result<(u32, usize, usize, u64, bool), String>)>> =
        Mutex::new(Vec::with_capacity(total));

    std::thread::scope(|scope| {
        for _ in 0..workers.max(1) {
            scope.spawn(|| loop {
                let i = next_idx.fetch_add(1, Ordering::Relaxed);
                if i >= total {
                    break;
                }
                let q = &queries[i];
                let mut store = Store::new();
                let res = match read_query(&mut store, &[], &q.defs, &q.assertions, "") {
                    Err(err) => Err(format!("query {}: {err}", q.num)),
                    Ok(mut terms) => match terms.pop() {
                        None => Err(format!("query {}: no assertions", q.num)),
                        Some(last) => {
                            // certify asks for hypotheses AND NOT goal. The last
                            // assertion already negates the goal, so negate it once more.
                            let goal = store.not(last);
                            let (outcome, used_sub) = if allow_subset {
                                certify_with_subset(&store, &terms, goal, cfg)
                            } else {
                                (certify(&store, &terms, goal, cfg), false)
                            };
                            match outcome {
                                CertOutcome::Checked(c) => {
                                    Ok((c.vars, c.clauses, c.proof_bytes, c.proof_steps, used_sub))
                                }
                                other => Err(format!("query {}: {other:?}", q.num)),
                            }
                        }
                    },
                };
                rows.lock().unwrap().push((q.num, q.stage.clone(), res));
            });
        }
    });

    let mut rows = rows.into_inner().unwrap();
    rows.sort_by_key(|r| r.0);
    for (n, stage, res) in rows {
        let (vars, clauses, bytes, steps, used_sub) = res?;
        if let Some(stage) = stage {
            println!("{n} {stage} {vars} {clauses} {bytes} {steps} {}", usize::from(used_sub));
        } else {
            println!("{n} {vars} {clauses} {bytes} {steps}");
        }
    }
    Ok(())
}

fn main() -> Result<(), String> {
    let mut mode = "caller";
    let mut workers: usize = 6;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--caller" => mode = "caller",
            "--round" => mode = "round",
            "--self-test" => mode = "self-test",
            "--workers" => {
                let v = args.next().ok_or("missing value for --workers")?;
                workers = v.parse().map_err(|_| format!("bad --workers: {v}"))?;
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    let cfg = Cadical::detect().map_err(|e| e.to_string())?;
    eprintln!("CaDiCaL {}", cfg.version);
    if mode == "self-test" {
        return self_test_subset(&cfg);
    }
    let mut text = String::new();
    io::stdin()
        .read_to_string(&mut text)
        .map_err(|e| e.to_string())?;
    match mode {
        "caller" => {
            let queries = parse_caller(&text)?;
            replay(&queries, false, workers, &cfg)
        }
        "round" => {
            let queries = parse_round(&text)?;
            replay(&queries, true, workers, &cfg)
        }
        _ => unreachable!(),
    }
}

//! Replay every QF_BV stage query of ironcrypto.ic-ec.fe64.inv.normalize or
//! ironcrypto.ic-ec.fe64.inv.normalize_range directly from the pinned v0.11.0
//! Intel assembly listing through IronProof's symbolic executor and CaDiCaL +
//! LRAT checker. Built as an example in a private copy of ironproof-x86.
use ironproof_cert::cert::driver::{Cadical, CertOutcome, certify};
use ironproof_cert::query::hook::{self, Query, QueryHook};
use ironproof_core::solver::Solver;
use ironproof_x86::driver::{find_function, target_function};
use ironproof_x86::prove::{Options, Status};
use ironproof_x86::sem::Config;
use ironproof_x86::stage::functional_staged;
use ironproof_x86::target::Target;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const EXPECTED_COUNT: usize = 15;

#[derive(Debug)]
struct Row {
    index: usize,
    vars: u32,
    clauses: usize,
    proof_bytes: usize,
    proof_steps: u64,
}

struct LratHook {
    cfg: Cadical,
    rows: Arc<Mutex<Vec<Row>>>,
    error: Arc<Mutex<Option<String>>>,
}

impl QueryHook for LratHook {
    fn before(&mut self, q: &Query) -> Option<String> {
        match certify(q.ts, q.assumptions, q.goal, &self.cfg) {
            CertOutcome::Checked(k) => {
                self.rows.lock().unwrap().push(Row {
                    index: q.number,
                    vars: k.vars,
                    clauses: k.clauses,
                    proof_bytes: k.proof_bytes,
                    proof_steps: k.proof_steps,
                });
                Some("checked-lrat".into())
            }
            other => {
                *self.error.lock().unwrap() =
                    Some(format!("query {} failed LRAT certification: {other:?}", q.number));
                None
            }
        }
    }

    fn after(&mut self, _q: &Query, _answer: &str) {}
}

fn dead_options() -> Result<Options, String> {
    // Use an impossible command so no uncertified SMT solver can ever answer.
    let dead = Solver::named("bitwuzla")
        .map_err(|e| format!("solver init: {e}"))?
        .with_command(vec!["ironproof-no-solver-allowed".into()]);
    let dead_int = Solver::named("z3")
        .map_err(|e| format!("int solver init: {e}"))?
        .with_command(vec!["ironproof-no-solver-allowed".into()]);
    Ok(Options {
        solver: dead,
        solver_version: "disabled".into(),
        timeout: Duration::from_secs(60),
        exec: Config::default(),
        replay: false,
        int_solver: dead_int,
        int_solver_version: "disabled".into(),
        cross_check: None,
        certify: None,
    })
}

fn run_target(target_text: &str, asm_text: &str, cfg: &Cadical) -> Result<Vec<Row>, String> {
    let mut target = Target::from_text(target_text).map_err(|e| format!("parse target: {e}"))?;
    if target.stages.len() != 3 {
        return Err(format!("expected 3 stages, got {}", target.stages.len()));
    }
    // Integer composition is checked in Lean 4's kernel, not by an SMT solver.
    target.composition = None;
    let func = find_function(asm_text, &target.probe.symbol)
        .map_err(|e| format!("find symbol {}: {e}", target.probe.symbol))?;
    let func = target_function(&target, &func).map_err(|e| format!("target function: {e}"))?;
    let opt = dead_options()?;

    let rows = Arc::new(Mutex::new(Vec::new()));
    let error = Arc::new(Mutex::new(None));
    hook::install(Box::new(LratHook {
        cfg: cfg.clone(),
        rows: Arc::clone(&rows),
        error: Arc::clone(&error),
    }));
    hook::begin(&target.id, "functional");
    let (res, _smt) = functional_staged(&target, &func, &opt);
    let _ = hook::uninstall();

    if let Some(err) = error.lock().unwrap().take() {
        return Err(err);
    }
    if res.status != Status::Proved {
        return Err(format!(
            "staged proof failed ({:?}): {}",
            res.status, res.summary
        ));
    }
    let out = rows.lock().unwrap().drain(..).collect::<Vec<_>>();
    Ok(out)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut target_path: Option<PathBuf> = None;
    let mut asm_path: Option<PathBuf> = None;
    let mut self_test = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" => {
                i += 1;
                target_path = args.get(i).map(PathBuf::from);
            }
            "--asm" => {
                i += 1;
                asm_path = args.get(i).map(PathBuf::from);
            }
            "--self-test" => self_test = true,
            other => {
                eprintln!("unknown argument: {other}");
                std::process::exit(2);
            }
        }
        i += 1;
    }
    let target_path = target_path.expect("--target required");
    let asm_path = asm_path.expect("--asm required");
    let target_text = std::fs::read_to_string(&target_path).expect("read target");
    let asm_text = std::fs::read_to_string(&asm_path).expect("read asm");
    let cfg = Cadical::detect().expect("cadical not found");

    if self_test {
        // Negative control: corrupt one postcondition and confirm LRAT certification refutes it.
        let needle = "\"U0 == bits(T0, 62)\"";
        assert!(
            target_text.contains(needle),
            "expected postcondition in normalize target"
        );
        let mutated = target_text.replacen(needle, "\"U0 == bits(T0 + 1, 62)\"", 1);
        match run_target(&mutated, &asm_text, &cfg) {
            Err(msg) if msg.contains("Refuted(") => return,
            other => panic!("expected Refuted on corrupted normalize stage, got {other:?}"),
        }
    }

    let rows = run_target(&target_text, &asm_text, &cfg).expect("normalize LRAT failed");
    assert_eq!(
        rows.len(),
        EXPECTED_COUNT,
        "expected {EXPECTED_COUNT} stage queries, got {}",
        rows.len()
    );
    for (idx, row) in rows.iter().enumerate() {
        assert_eq!(row.index, idx + 1, "query numbering mismatch");
        println!(
            "{} {} {} {} {}",
            row.index, row.vars, row.clauses, row.proof_bytes, row.proof_steps
        );
    }
}

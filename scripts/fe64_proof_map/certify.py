"""Recheck v0.11.0 fe64 QF_BV queries using the pinned IronProof LRAT checker."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile

from recording import CALLER, LISTING, PREFIX, ROUND, require

HERE = Path(__file__).resolve().parent
COMMIT = "6d4ccc2498863ba12db45fb35077ff7e365eb850"
QUERIES = "a971204ee6ea9c126923098c7a2f405ae4f2a5869a4db290e65a8bb54284b3b6"
ROUND_QUERIES = "9af83c21de15a20fdf298f698078f477c97d38f33ff04d1e7190debcbbb5d85c"
BLASTER = "1ce65f47eef1865b41c37d738c424f969ab39f312db2d6c829465aee5383021a"
COUNT = 266
ROUND_COUNT = 1863
ROUND_STAGES = 75
NORMALIZE_COUNT = 15


def query_bytes(directory):
    data = (directory / "check-cache" / (CALLER + ".smt2")).read_bytes()
    require(hashlib.sha256(data).hexdigest() == QUERIES, "unexpected caller query archive")
    return data


def listing_path(directory):
    path = directory / "ct-audit.x86_64.intel.s"
    data = path.read_bytes()
    require(hashlib.sha256(data).hexdigest() == LISTING, "unexpected release listing")
    return path


def round_query_bytes(path):
    data = path.read_bytes()
    require(hashlib.sha256(data).hexdigest() == ROUND_QUERIES, "unexpected round query archive")
    return data


def install(root, work):
    """Extract a committed tree, ignoring local modifications and old proof caches."""
    data = subprocess.run(
        ["git", "--no-replace-objects", "-C", str(root.resolve()), "archive", "--format=tar",
         COMMIT, "Cargo.toml", "Cargo.lock", "crates", "ontology/targets"],
        check=True, stdout=subprocess.PIPE,
    ).stdout
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
        for member in archive:
            if member.isdir():
                continue
            dest = work / member.name
            require(member.isfile() and dest.resolve().is_relative_to(work), "bad archive member")
            dest.parent.mkdir(parents=True, exist_ok=True)
            with archive.extractfile(member) as src, dest.open("xb") as out:
                shutil.copyfileobj(src, out)
    package = work / "crates/ironproof-cert"
    path = package / "src/cert/blast.rs"
    source = path.read_text(encoding="utf-8")
    require(hashlib.sha256(source.encode()).hexdigest() == BLASTER, "unexpected bit-blaster")
    header = "pub fn mul_bits(&mut self, a: &[Lit], b: &[Lit]) -> Vec<Lit> {"
    require(source.count(header) == 1, "ambiguous multiplication implementation")
    source = source.replace(
        header,
        header
        + "\n        if let Some(p) = signed_unit(self, a, b) { return p; }"
        + "\n        if let Some(p) = signed_tail(self, a, b) { return p; }",
    )
    source += "\n" + (HERE / "signed_unit.rs").read_text(encoding="utf-8")
    path.write_text(source, encoding="utf-8")
    (package / "examples").mkdir(exist_ok=True)
    shutil.copyfile(HERE / "caller_lrat.rs", package / "examples/caller_lrat.rs")
    x86 = work / "crates/ironproof-x86"
    (x86 / "examples").mkdir(exist_ok=True)
    shutil.copyfile(HERE / "normalize_lrat.rs", x86 / "examples/normalize_lrat.rs")


def report_simple(label, lines, expected):
    rows = []
    for n, line in enumerate(lines, start=1):
        fields = line.split()
        require(len(fields) == 5 and all(x.isdecimal() for x in fields), "invalid checker output")
        index, variables, clauses, size, steps = map(int, fields)
        require(index == n and min(variables, clauses, size, steps) > 0, "invalid certificate row")
        rows.append((clauses, size, steps))
    require(len(rows) == expected, "missing or extra certificate")
    clauses, size, steps = map(sum, zip(*rows))
    print(f"LRAT checked {expected}/{expected} {label} queries, {clauses} clauses, "
          f"{size} proof bytes, {steps} steps. Last proof: {rows[-1][1]} bytes.")
    return clauses, size, steps


def report(lines):
    return report_simple("caller", lines, COUNT)


def report_normalize(name, lines):
    return report_simple(f"{name} QF_BV stage", lines, NORMALIZE_COUNT)


def report_round(lines, expected_stages):
    rows = []
    seen_stages = []
    subset_used = 0
    for n, line in enumerate(lines, start=1):
        fields = line.split()
        require(len(fields) == 7 and all(fields[i].isdecimal() for i in (0, 2, 3, 4, 5, 6)),
                "invalid round checker output")
        index = int(fields[0])
        stage = fields[1]
        variables, clauses, size, steps, used_sub = map(int, fields[2:])
        require(index == n and min(variables, clauses, size, steps) > 0 and used_sub in (0, 1),
                "invalid round certificate row")
        if not seen_stages or seen_stages[-1] != stage:
            seen_stages.append(stage)
        subset_used += used_sub
        rows.append((stage, clauses, size, steps))
    require(len(rows) == ROUND_COUNT, "missing or extra round certificate")
    # Every stage with at least one QF_BV query must appear in target order.
    target_names = [s["name"] for s in expected_stages]
    require(len(target_names) == ROUND_STAGES, "unexpected round target stage count")
    pos = 0
    for stage in seen_stages:
        while pos < len(target_names) and target_names[pos] != stage:
            pos += 1
        require(pos < len(target_names), f"unexpected round stage order at {stage}")
        pos += 1
    clauses = sum(r[1] for r in rows)
    size = sum(r[2] for r in rows)
    steps = sum(r[3] for r in rows)
    max_row = max(enumerate(rows, start=1), key=lambda item: item[1][2])
    print(f"LRAT checked {ROUND_COUNT}/{ROUND_COUNT} round QF_BV stage queries "
          f"({len(seen_stages)} non-empty of {ROUND_STAGES} stages, {subset_used} via hypothesis subsetting), "
          f"{clauses} clauses, {size} proof bytes, {steps} steps. "
          f"Max proof: {max_row[1][2]} bytes (q{max_row[0]} {max_row[1][0]}).")
    return clauses, size, steps


def replay(root, directory, round_queries=None, workers=6, only="all"):
    # No solver result, proof text or certificate tally is read from the cache.
    run_caller = only in ("all", "caller")
    run_norm = only in ("all", "normalize")
    run_round = only in ("all", "round")

    data = query_bytes(directory) if run_caller else None
    asm_path = listing_path(directory) if run_norm else None
    if run_round and round_queries is None:
        candidate = directory / "check-cache" / (ROUND + ".smt2")
        if candidate.is_file():
            round_queries = candidate
    if only == "round":
        require(round_queries is not None, "--only round requires --round-queries or cached round .smt2")
    round_data = round_query_bytes(round_queries) if (run_round and round_queries is not None) else None

    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp).resolve()
        install(root, work)
        env = os.environ.copy()
        env["CARGO_TARGET_DIR"] = str(work / "target")
        env["IRONPROOF_CERTIFY_TIMEOUT"] = "600"
        env["IRONPROOF_CERTIFY_MAX_PROOF_MIB"] = "256"
        cert_opts = ["--offline", "--locked", "--release", "-p", "ironproof-cert"]
        x86_opts = ["--offline", "--locked", "--release", "-p", "ironproof-x86"]
        subprocess.run(["cargo", "test", *cert_opts, "--lib", "signed_unit_tests"],
                       cwd=work, env=env, check=True)
        total = 0
        if run_caller or round_data is not None:
            subprocess.run(["cargo", "run", *cert_opts, "--example", "caller_lrat", "--", "--self-test"],
                           cwd=work, env=env, check=True)
        if run_caller:
            result = subprocess.run(
                ["cargo", "run", *cert_opts, "--example", "caller_lrat", "--",
                 "--caller", "--workers", str(workers)],
                cwd=work, env=env, input=data, stdout=subprocess.PIPE, check=True,
            )
            report(result.stdout.decode("ascii").splitlines())
            total += COUNT
        if run_norm:
            targets_dir = work / "ontology/targets"
            subprocess.run(
                ["cargo", "run", *x86_opts, "--example", "normalize_lrat", "--",
                 "--target", str(targets_dir / (PREFIX + "normalize.json")),
                 "--asm", str(asm_path), "--self-test"],
                cwd=work, env=env, check=True,
            )
            for name in ("normalize", "normalize_range"):
                n_result = subprocess.run(
                    ["cargo", "run", *x86_opts, "--example", "normalize_lrat", "--",
                     "--target", str(targets_dir / (PREFIX + name + ".json")),
                     "--asm", str(asm_path)],
                    cwd=work, env=env, stdout=subprocess.PIPE, check=True,
                )
                report_normalize(name, n_result.stdout.decode("ascii").splitlines())
                total += NORMALIZE_COUNT
        if round_data is not None:
            target = json.loads(
                (work / "ontology/targets" / (PREFIX + "round.json")).read_bytes()
            )
            r_result = subprocess.run(
                ["cargo", "run", *cert_opts, "--example", "caller_lrat", "--",
                 "--round", "--workers", str(workers)],
                cwd=work, env=env, input=round_data, stdout=subprocess.PIPE, check=True,
            )
            report_round(r_result.stdout.decode("ascii").splitlines(), target["stages"])
            total += ROUND_COUNT
        if only == "all":
            if round_data is not None:
                print(f"Combined QF_BV LRAT total: {total}/{total} queries "
                      f"(caller {COUNT} + round {ROUND_COUNT} + normalize {NORMALIZE_COUNT} + normalize_range {NORMALIZE_COUNT}).")
            else:
                print(f"Combined QF_BV LRAT total: {total}/{total} queries "
                      f"(caller {COUNT} + normalize {NORMALIZE_COUNT} + normalize_range {NORMALIZE_COUNT}; pass --round-queries for round {ROUND_COUNT}).")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ironproof", required=True, type=Path)
    parser.add_argument("--recording", required=True, type=Path)
    parser.add_argument(
        "--round-queries",
        type=Path,
        help="optional archived round .smt2 file (auto-detected if present in recording/check-cache)",
    )
    parser.add_argument("--workers", type=int, default=6)
    parser.add_argument(
        "--only",
        choices=("all", "caller", "round", "normalize"),
        default="all",
        help="run only a subset of the QF_BV LRAT replays",
    )
    args = parser.parse_args()
    replay(args.ironproof, args.recording, args.round_queries, args.workers, args.only)

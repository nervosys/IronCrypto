//! Constructed device, key and scan fixtures. No actual hardware claims.
use ic_core::{its::*, Result};
use ironkeys::{
    inventory::{KeyReport, KeyRole},
    Custody, Provider, ProviderKind, QuantumExposure,
};
use nervosys_resilience::{inventory, Journal, Witness};
use std::{
    fs,
    io::Write,
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
};

#[derive(Clone)]
struct Device(Binding, Arc<AtomicU64>, ProviderKind);
impl Counter for Device {
    fn next(&self, b: Binding) -> Result<u64> {
        ic_core::ensure!(b == self.0, ProviderRefused, "unprovisioned binding");
        Ok(self.1.load(Ordering::SeqCst))
    }
    fn advance(&mut self, b: Binding, expected: u64) -> Result<()> {
        self.next(b)?;
        self.1
            .compare_exchange(expected, expected + 1, Ordering::SeqCst, Ordering::SeqCst)
            .map(|_| ())
            .map_err(|_| ic_core::err!(ProviderRefused, "duplicate"))
    }
}
impl Witness for Device {
    fn provider(&self) -> Provider {
        Provider::new(self.2)
    }
}

#[test]
fn journal_handles_restarts_and_external_rollback() {
    let path = std::env::temp_dir().join(format!("resilience-fixture-{}", std::process::id()));
    fs::create_dir(&path).unwrap();
    let b = Binding {
        endpoint: Endpoint {
            id: Identity {
                stream: 123,
                direction: Direction::Reverse,
            },
            role: Role::Send,
        },
        evidence: Evidence {
            source: 7,
            batch: 9,
            min_bits: 2000,
        },
        width: 5,
        count: 2,
    };
    let mut dev = Device(b, Arc::new(AtomicU64::new(0)), ProviderKind::Software);
    assert!(Journal::attach(path.clone(), dev.clone()).is_err());
    dev.2 = ProviderKind::Tpm2;
    let mount = || Journal::attach(path.clone(), dev.clone()).unwrap();
    assert!(mount().next(Binding { width: 6, ..b }).is_err());
    let mut copy = [5; 134];
    let mut first = Book::mount(b.endpoint, b.evidence, 5, &mut copy, mount()).unwrap();
    let mut restored = [5; 134];
    let mut stale = Book::mount(b.endpoint, b.evidence, 5, &mut restored, mount()).unwrap();
    assert_eq!(first.seal(&mut [0; 5]).unwrap().sequence, 0);
    assert!(stale.seal(&mut [0; 5]).is_err());
    drop(first);
    drop(stale);
    let receipt = fs::read_dir(&path).unwrap().next().unwrap().unwrap().path();
    fs::remove_file(&receipt).unwrap();
    assert!(mount().next(b).is_err());
    mount().reconcile(b).unwrap();
    assert_eq!(mount().next(b).unwrap(), 1);
    assert!(mount().reconcile(b).is_err());
    fs::write(&receipt, b"damaged").unwrap();
    assert!(mount().next(b).is_err());
    fs::remove_file(receipt).unwrap();
    fs::remove_dir(path).unwrap();
}

fn assess(source: &str, doc: String) -> String {
    let exe = std::env::var_os("IC_RESILIENCE_BIN")
        .expect("set IC_RESILIENCE_BIN to the workspace ic binary");
    let mut child = Command::new(exe)
        .args([
            "resilience",
            "assess",
            "--scenario",
            "p-equals-np",
            source,
            "--json",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(doc.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn ironkeys_reports_cross_the_cli_boundary() {
    let keys = [KeyReport {
        algorithm: "ecdsa-p384-sha384",
        role: KeyRole::Signing,
        custody: Custody::Hardware,
        exposure: QuantumExposure::Vulnerable,
    }];
    let result = assess("--ironkeys", inventory(keys).to_string());
    assert!(result.contains("affected") && result.contains("ecdsa-p384-sha384"));
    assert!(result.contains("\"reported_complete\":false"));
}

#[test]
fn canonical_scanner_records_cross_the_cli_boundary() {
    use ics_core::{Coverage, Finding, Observation, ScanRecord};
    let mut coverage = Coverage::default();
    coverage.excluded.push("excluded-test".into());
    let scan = ScanRecord {
        tool_version: "fixture".into(),
        tree: "constructed".into(),
        coverage,
        components: vec![],
        rules: vec![],
        knowledge: vec![],
        findings: vec![Finding {
            rule: "fixture@1".into(),
            path: "untrusted".into(),
            line: 1,
            observation: Observation::Declared,
            message: String::new(),
            excerpt: "private-content".into(),
            sources: vec![],
            subject: "aes-256-gcm".into(),
            verdicts: vec![],
        }],
    };
    let result = assess("--scanner", scan.to_json().unwrap().to_string());
    assert!(result.contains("affected") && result.contains("aes-256-gcm"));
    assert!(result.contains("\"coverage_gaps\":1"));
    assert!(!result.contains("private-content"));
}

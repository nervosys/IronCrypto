//! NERVOSYS offline custody adapter. Requires an independently provisioned
//! monotonic witness. Provider metadata alone cannot prove this capability.
#![forbid(unsafe_code)]
use ic_core::{
    ensure,
    its::{Binding, Counter, Role},
    Result,
};
use ic_json::Json;
use ironkeys::{
    inventory::{KeyReport, KeyRole},
    CustodyPolicy, Provider,
};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    path::PathBuf,
};

/// Only reports explicitly supplied by the host are visible. Never assert
/// coverage of a device inventory merely because all open handles were read.
pub fn inventory(reports: impl IntoIterator<Item = KeyReport>) -> Json {
    let mut keys: Vec<_> = reports
        .into_iter()
        .map(|r| {
            let role = match r.role {
                KeyRole::Signing => "sign",
                KeyRole::Agreement => "agree",
            };
            (r.algorithm, r.custody.id(), role)
        })
        .collect();
    keys.sort_unstable();
    Json::object([
        ("schema", Json::str("ironkeys-resilience/1")),
        ("coverage", Json::object([("complete", Json::Bool(false))])),
        (
            "keys",
            Json::Array(
                keys.into_iter()
                    .map(|(a, c, r)| {
                        Json::object([
                            ("algorithm", Json::str(a)),
                            ("custody", Json::str(c)),
                            ("role", Json::str(r)),
                        ])
                    })
                    .collect(),
            ),
        ),
    ])
}

/// Hardware integration point. Bind each independent source batch to one
/// immutable Binding at provisioning; reject a new identity for an old batch.
/// The device must support durable compare-and-advance across hosts, including
/// after restart, and must never recreate missing state on demand.
pub trait Witness: Counter {
    fn provider(&self) -> Provider;
}

/// File journal plus independent monotonic witness. The directory must be
/// private to the operator, outside the scanned tree, and already exist.
/// The journal records only public metadata. The witness is authoritative.
pub struct Journal<W> {
    dir: PathBuf,
    device: W,
}

fn storage(_: std::io::Error) -> ic_core::Error {
    ic_core::err!(ProviderRefused, "custody journal unavailable")
}

impl<W: Witness> Journal<W> {
    pub fn attach(dir: PathBuf, device: W) -> Result<Self> {
        ensure!(
            CustodyPolicy::Hardware.permits(&device.provider()),
            ProviderRefused,
            "local hardware custody required"
        );
        let md = dir.symlink_metadata().map_err(storage)?;
        ensure!(
            md.is_dir() && !md.is_symlink(),
            ProviderRefused,
            "bad journal directory"
        );
        Ok(Self { dir, device })
    }

    fn record(&self, b: Binding, n: u64) -> (PathBuf, String) {
        let id = b.endpoint.id;
        let role = match b.endpoint.role {
            Role::Send => "send",
            Role::Receive => "receive",
        };
        let path = self.dir.join(format!(
            "{:016x}-{}-{role}-{n:016x}.spent",
            id.stream, id.direction as u8
        ));
        let e = b.evidence;
        let line = format!(
            "NERVOSYS-1 {} {} {role} {} {} {} {} {} {n}\n",
            id.stream, id.direction as u8, e.source, e.batch, e.min_bits, b.width, b.count
        );
        (path, line)
    }

    fn write(&self, b: Binding, n: u64) -> Result<()> {
        let (path, line) = self.record(b, n);
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(storage)?;
        f.write_all(line.as_bytes()).map_err(storage)?;
        f.sync_all().map_err(storage)?;
        #[cfg(unix)]
        File::open(&self.dir)
            .and_then(|d| d.sync_all())
            .map_err(storage)?;
        Ok(())
    }

    /// Explicit offline reconciliation after an interrupted journal write.
    /// Only recreate the current missing receipt, never reset a counter or
    /// overwrite an existing file. A corrupt receipt needs operator review.
    pub fn reconcile(&self, b: Binding) -> Result<()> {
        let n = self.device.next(b)?;
        ensure!(
            n > 0 && n <= b.count,
            ProviderRefused,
            "invalid witness position"
        );
        self.write(b, n)
    }
}

impl<W: Witness> Counter for Journal<W> {
    fn next(&self, b: Binding) -> Result<u64> {
        let n = self.device.next(b)?;
        ensure!(
            n <= b.count,
            ProviderRefused,
            "position outside provisioned book"
        );
        if n > 0 {
            let (path, line) = self.record(b, n);
            let mut saved = String::new();
            File::open(path)
                .map_err(storage)?
                .take(512)
                .read_to_string(&mut saved)
                .map_err(storage)?;
            ensure!(saved == line, ProviderRefused, "checkpoint mismatch");
        }
        if n < b.count {
            ensure!(
                !self.record(b, n + 1).0.try_exists().map_err(storage)?,
                ProviderRefused,
                "witness behind journal"
            );
        }
        Ok(n)
    }
    fn advance(&mut self, b: Binding, expected: u64) -> Result<()> {
        ensure!(
            expected < b.count && self.next(b)? == expected,
            ProviderRefused,
            "stale book"
        );
        self.device.advance(b, expected)?;
        self.write(b, expected + 1)
    }
}

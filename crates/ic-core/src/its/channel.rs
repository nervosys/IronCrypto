//! Fixed-size messages and burn-before-use sequencing.

use super::{authenticate, xor, Evidence};
use crate::{ct, ensure, module, Result, Zeroize};

/// Header (stream, direction, sequence, length) plus matrix extension and mask.
pub const PAGE_OVERHEAD: usize = 25 + 32;

/// Independent directions. Each needs an unrelated book of random bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Direction {
    /// Initiator to responder.
    Forward = 0,
    /// Responder to initiator.
    Reverse = 1,
}

/// Local permission on a single book.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// May encrypt only.
    Send,
    /// May verify and decrypt only.
    Receive,
}

/// A globally unique book number bound to one direction. Rotate on refill.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Identity {
    /// Nonzero public stream ID assigned out of band.
    pub stream: u64,
    /// Direction relative to the designated initiator.
    pub direction: Direction,
}

/// Counter namespace. Each endpoint has its own trusted state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Endpoint {
    /// Authenticated identity of the shared pages.
    pub id: Identity,
    /// Local access.
    pub role: Role,
}

/// Immutable public provisioning record. Changing the frame width on
/// restore could otherwise overlap previously consumed pad bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Binding {
    /// Unique stream, direction and local role.
    pub endpoint: Endpoint,
    /// Provenance of the entire book.
    pub evidence: Evidence,
    /// Fixed payload length in bytes.
    pub width: u64,
    /// Number of pages in the original book.
    pub count: u64,
}

/// Trusted persistent high-water mark, independent of the book and backups.
/// Implementations must reject missing, mismatched and corrupt state.
/// A caller cannot emulate this contract by loading a number from the same
/// snapshot as the keys. Every successful advance must be durable and atomic.
pub trait Counter {
    /// Next unused sequence at this endpoint. Never initialize on read.
    fn next(&self, binding: Binding) -> Result<u64>;
    /// Compare against expected, then durably increment by one. One winner
    /// across all concurrent processes. Ambiguous outcomes must return error.
    fn advance(&mut self, binding: Binding, expected: u64) -> Result<()>;
}

/// Public envelope. The ciphertext is carried separately.
#[derive(Clone, Copy, Debug)]
pub struct Frame {
    /// Intended stream and direction.
    pub id: Identity,
    /// Monotonic page index starting at zero.
    pub sequence: u64,
    /// Single-use authentication tag.
    pub tag: [u8; 16],
}

/// Pre-positioned single-direction key material. Never clone or serialize.
/// Re-opening the original material after a crash requires the same counter.
/// A failed authentication consumes the page. Peers must resynchronize
/// out of band if a page is lost. No automatic forward skips.
pub struct Book<'a, C: Counter> {
    endpoint: Endpoint,
    evidence: Evidence,
    width: usize,
    pages: &'a mut [u8],
    cursor: u64,
    counter: C,
    poisoned: bool,
}

impl<C: Counter> Drop for Book<'_, C> {
    fn drop(&mut self) {
        self.pages.zeroize();
    }
}

fn header(id: Identity, sequence: u64, len: usize) -> [u8; 25] {
    let mut h = [0; 25];
    h[..8].copy_from_slice(&id.stream.to_be_bytes());
    h[8] = id.direction as u8;
    h[9..17].copy_from_slice(&sequence.to_be_bytes());
    h[17..].copy_from_slice(&(len as u64).to_be_bytes());
    h
}

impl<'a, C: Counter> Book<'a, C> {
    /// Bind the entire original book, including any already consumed prefix.
    /// Use only assessed, independently extracted bytes, pre-shared offline.
    /// Evidence describes the physical source before extraction: for a book
    /// extracted in several batches, [`Evidence::combine`] of their records,
    /// which must claim at least `8 * pages.len() + 256` bits. The counter
    /// must be provisioned for this exact book, frame width and endpoint.
    pub fn mount(
        endpoint: Endpoint,
        evidence: Evidence,
        width: usize,
        pages: &'a mut [u8],
        counter: C,
    ) -> Result<Self> {
        let mut book = Self {
            endpoint,
            evidence,
            width,
            pages,
            cursor: 0,
            counter,
            poisoned: false,
        };
        module::emergency_operational()?;
        ensure!(
            endpoint.id.stream != 0 && width != 0,
            InvalidParameter,
            "missing stream or frame width"
        );
        let size = Self::page_size(width)?;
        ensure!(
            !book.pages.is_empty() && book.pages.len().is_multiple_of(size),
            InvalidLength,
            "partial or empty page book"
        );
        let bits = (book.pages.len() as u64)
            .checked_mul(8)
            .and_then(|n| n.checked_add(256))
            .ok_or(crate::err!(InvalidLength, "book too large"))?;
        ensure!(
            evidence.source != 0 && evidence.batch != 0 && evidence.min_bits >= bits,
            EntropyFailure,
            "insufficient source evidence"
        );
        book.cursor = book.counter.next(book.binding())?;
        ensure!(
            book.cursor <= (book.pages.len() / size) as u64,
            ProviderRefused,
            "counter outside book"
        );
        book.pages[..book.cursor as usize * size].zeroize();
        Ok(book)
    }

    fn binding(&self) -> Binding {
        Binding {
            endpoint: self.endpoint,
            evidence: self.evidence,
            width: self.width as u64,
            count: (self.pages.len() / (self.width * 2 + PAGE_OVERHEAD)) as u64,
        }
    }

    fn page_size(n: usize) -> Result<usize> {
        n.checked_mul(2)
            .and_then(|x| x.checked_add(PAGE_OVERHEAD))
            .ok_or(crate::err!(InvalidLength, "page size overflow"))
    }

    /// Public provisioning metadata.
    pub fn evidence(&self) -> Evidence {
        self.evidence
    }

    /// Number of whole frames still available to this handle.
    pub fn remaining(&self) -> u64 {
        if self.poisoned {
            return 0;
        }
        (self.pages.len() / (self.width * 2 + PAGE_OVERHEAD)) as u64 - self.cursor
    }

    fn consume<T>(
        &mut self,
        role: Role,
        len: usize,
        operation: impl FnOnce(&[u8], &[u8]) -> Result<T>,
    ) -> Result<T> {
        module::emergency_operational()?;
        ensure!(
            !self.poisoned && self.endpoint.role == role,
            ProviderRefused,
            "book unavailable for this operation"
        );
        ensure!(len == self.width, InvalidLength, "wrong frame length");
        ensure!(
            self.remaining() != 0,
            CounterExhausted,
            "page book exhausted"
        );
        let size = Self::page_size(self.width)?;
        let start = self.cursor as usize * size;
        self.poisoned = true;
        self.counter.advance(self.binding(), self.cursor)?;
        self.cursor += 1;
        let page = &mut self.pages[start..start + size];
        let (pad, key) = page.split_at(self.width);
        let result = operation(pad, key);
        page.zeroize();
        self.poisoned = false;
        result
    }

    /// Encrypt exactly one fixed-width message in place and authenticate it.
    pub fn seal(&mut self, body: &mut [u8]) -> Result<Frame> {
        let id = self.endpoint.id;
        let sequence = self.cursor;
        self.consume(Role::Send, body.len(), |pad, key| {
            xor(body, pad);
            let mut tag = [0; 16];
            authenticate(&header(id, sequence, body.len()), body, key, &mut tag);
            Ok(Frame { id, sequence, tag })
        })
    }

    /// Verify before decryption. Invalid routing and replays consume no key.
    /// A bad tag on the next expected frame burns that page, even on failure.
    pub fn open(&mut self, frame: &Frame, body: &mut [u8]) -> Result<()> {
        module::emergency_operational()?;
        ensure!(
            frame.id == self.endpoint.id && frame.sequence == self.cursor,
            AuthenticationFailed,
            "wrong stream, direction or sequence"
        );
        self.consume(Role::Receive, body.len(), |pad, key| {
            let mut expected = crate::Zeroizing::new([0; 16]);
            authenticate(
                &header(frame.id, frame.sequence, body.len()),
                body,
                key,
                &mut expected,
            );
            ensure!(
                ct::verify(&expected[..], &frame.tag),
                AuthenticationFailed,
                "invalid frame"
            );
            xor(body, pad);
            Ok(())
        })
    }
}

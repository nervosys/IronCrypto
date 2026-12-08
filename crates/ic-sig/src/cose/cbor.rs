//! The CBOR that COSE needs, and no more: RFC 8949 section 4.2.1's core
//! deterministic encoding written, and well-formed CBOR read.
//!
//! # What is read
//!
//! One well-formed data item, and nothing else. In either [`Mode`] each of
//! these is refused, as `MalformedEncoding`:
//!
//! - anything truncated, or a length or count past the end of the input;
//! - an indefinite length (additional information 31), which is valid CBOR
//!   that this reader does not support, and the reserved values 28 to 30;
//! - a map with the same key twice. Keys are compared as values, so `1`
//!   written in one byte and in two is one key twice; keys that are neither
//!   integers nor strings are compared by their encodings;
//! - a text string that is not UTF-8;
//! - nesting deeper than [`MAX_DEPTH`];
//! - anything after the item, where the caller asks for exactly one.
//!
//! [`Mode::WellFormed`] reads heads of any length, map keys in any order,
//! floats and simple values: what another implementation may send.
//! [`Mode::Deterministic`] refuses each of those that RFC 8949 section 4.2.1
//! does not produce: a head longer than its argument needs, keys out of the
//! bytewise order of their encodings, and floats and simple values but
//! `false`, `true` and `null`.
//!
//! Integers beyond 64 bits (bignum tags) are not interpreted; a tag is
//! carried with the item it encloses, whatever its number.
//!
//! # What is written
//!
//! [`Encoder`] writes each head in its shortest form. It cannot know the
//! order a caller emits a map's entries in, so a map is the caller's to
//! sort; [`check`] refuses one that is not, and the COSE layer above sorts
//! every map it writes.

use alloc::vec::Vec;
use ic_core::{ensure, err, Result};

/// The deepest nesting read: a header value inside a map inside an array,
/// and so on, at most this many levels down.
pub const MAX_DEPTH: usize = 16;

const UNSIGNED: u8 = 0;
const NEGATIVE: u8 = 1;
const BYTES: u8 = 2;
const TEXT: u8 = 3;
const ARRAY: u8 = 4;
const MAP: u8 = 5;
const TAG: u8 = 6;

/// A CBOR writer, each head in its shortest form.
#[derive(Debug, Default, Clone)]
pub struct Encoder {
    out: Vec<u8>,
}

impl Encoder {
    /// An empty encoder.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn head(&mut self, major: u8, arg: u64) {
        let m = major << 5;
        if arg < 24 {
            self.out.push(m | arg as u8);
        } else if arg <= 0xff {
            self.out.extend_from_slice(&[m | 24, arg as u8]);
        } else if arg <= 0xffff {
            self.out.push(m | 25);
            self.out.extend_from_slice(&(arg as u16).to_be_bytes());
        } else if arg <= 0xffff_ffff {
            self.out.push(m | 26);
            self.out.extend_from_slice(&(arg as u32).to_be_bytes());
        } else {
            self.out.push(m | 27);
            self.out.extend_from_slice(&arg.to_be_bytes());
        }
    }

    /// An unsigned integer.
    pub fn unsigned(&mut self, value: u64) -> &mut Self {
        self.head(UNSIGNED, value);
        self
    }

    /// An integer, positive or negative.
    pub fn int(&mut self, value: i64) -> &mut Self {
        if value >= 0 {
            self.head(UNSIGNED, value as u64);
        } else {
            // -1 - value, which for a negative value is its complement.
            self.head(NEGATIVE, !value as u64);
        }
        self
    }

    /// A byte string.
    pub fn bytes(&mut self, value: &[u8]) -> &mut Self {
        self.head(BYTES, value.len() as u64);
        self.out.extend_from_slice(value);
        self
    }

    /// A text string.
    pub fn text(&mut self, value: &str) -> &mut Self {
        self.head(TEXT, value.len() as u64);
        self.out.extend_from_slice(value.as_bytes());
        self
    }

    /// The head of an array of `len` items; the items follow.
    pub fn array(&mut self, len: usize) -> &mut Self {
        self.head(ARRAY, len as u64);
        self
    }

    /// The head of a map of `len` entries; the entries follow, key then
    /// value, in the bytewise order of the keys' encodings.
    pub fn map(&mut self, len: usize) -> &mut Self {
        self.head(MAP, len as u64);
        self
    }

    /// A tag; the item it encloses follows.
    pub fn tag(&mut self, number: u64) -> &mut Self {
        self.head(TAG, number);
        self
    }

    /// `false` or `true`.
    pub fn bool(&mut self, value: bool) -> &mut Self {
        self.out.push(if value { 0xf5 } else { 0xf4 });
        self
    }

    /// `null`.
    pub fn null(&mut self) -> &mut Self {
        self.out.push(0xf6);
        self
    }

    /// An item already encoded, which must be exactly one deterministic item
    /// as [`check`] reads it.
    pub fn raw(&mut self, item: &[u8]) -> Result<&mut Self> {
        check(item)?;
        self.out.extend_from_slice(item);
        Ok(self)
    }

    /// The bytes written.
    #[must_use]
    pub fn finish(self) -> Vec<u8> {
        self.out
    }
}

/// How strictly to read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Mode {
    /// Any well-formed item within this module's limits: heads of any
    /// length, map keys in any order. What a received message is read as.
    #[default]
    WellFormed,
    /// RFC 8949 section 4.2.1 core deterministic encoding as well: shortest
    /// heads, map keys in the bytewise order of their encodings, and no
    /// floating-point or simple values but `false`, `true` and `null`.
    Deterministic,
}

/// An item's head: its major type, its argument, and how many bytes the head
/// took.
struct Head {
    major: u8,
    info: u8,
    arg: u64,
    len: usize,
}

fn malformed<T>() -> Result<T> {
    Err(err!(
        MalformedEncoding,
        "cbor is malformed or outside what is read"
    ))
}

fn read_head(buf: &[u8], mode: Mode) -> Result<Head> {
    let Some(&first) = buf.first() else {
        return malformed();
    };
    let major = first >> 5;
    let info = first & 0x1f;
    let (arg, len) = match info {
        0..=23 => (u64::from(info), 1),
        24..=27 => {
            let n = 1usize << (info - 24);
            let Some(bytes) = buf.get(1..1 + n) else {
                return malformed();
            };
            let mut arg = 0u64;
            for b in bytes {
                arg = (arg << 8) | u64::from(*b);
            }
            // Section 4.2.1: the shortest form. A one-byte argument below 24
            // belongs in the initial byte, and each longer form must need
            // its length. A float's bytes are not an argument, and major
            // type 7 is refused below in this mode anyway.
            let floor = match info {
                24 => 24,
                25 => 0x100,
                26 => 0x1_0000,
                _ => 0x1_0000_0000,
            };
            if mode == Mode::Deterministic && arg < floor {
                return malformed();
            }
            (arg, 1 + n)
        }
        // 28 to 30 are reserved; 31 is an indefinite length or "break",
        // which neither mode reads.
        _ => return malformed(),
    };
    Ok(Head {
        major,
        info,
        arg,
        len,
    })
}

fn length(arg: u64) -> Result<usize> {
    usize::try_from(arg).map_err(|_| err!(MalformedEncoding, "cbor length too large"))
}

/// A map key as a value rather than as bytes, so that one key written with
/// two head lengths is still one key. Keys that are not integers or strings
/// are compared by their encodings.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Key<'a> {
    Int(u8, u64),
    Str(u8, &'a [u8]),
    Other(&'a [u8]),
}

fn key_of(raw: &[u8]) -> Result<Key<'_>> {
    let h = read_head(raw, Mode::WellFormed)?;
    Ok(match h.major {
        UNSIGNED | NEGATIVE => Key::Int(h.major, h.arg),
        BYTES | TEXT => Key::Str(h.major, &raw[h.len..]),
        _ => Key::Other(raw),
    })
}

/// The length of the item at the start of `buf`, which is checked to be
/// well-formed, and in `Deterministic` mode deterministic, all the way down.
fn item_len(buf: &[u8], depth: usize, mode: Mode) -> Result<usize> {
    ensure!(
        depth <= MAX_DEPTH,
        MalformedEncoding,
        "cbor nested too deeply"
    );
    let h = read_head(buf, mode)?;
    let rest = &buf[h.len..];
    let body = match h.major {
        UNSIGNED | NEGATIVE => 0,
        BYTES | TEXT => {
            let n = length(h.arg)?;
            let Some(content) = rest.get(..n) else {
                return malformed();
            };
            if h.major == TEXT && core::str::from_utf8(content).is_err() {
                return malformed();
            }
            n
        }
        ARRAY | MAP => {
            let count = length(h.arg)?;
            let per = if h.major == MAP { 2 } else { 1 };
            // Every item is at least a byte: a count beyond what remains is
            // refused before anything loops over it.
            ensure!(
                count.checked_mul(per).is_some_and(|n| n <= rest.len()),
                MalformedEncoding,
                "cbor count exceeds the input"
            );
            let mut at = 0;
            let mut previous: Option<&[u8]> = None;
            let mut keys = Vec::new();
            for _ in 0..count {
                let n = item_len(&rest[at..], depth + 1, mode)?;
                if h.major == MAP {
                    let key = &rest[at..at + n];
                    if mode == Mode::Deterministic {
                        // Strictly increasing: unsorted and duplicate keys
                        // alike are refused.
                        if previous.is_some_and(|p| p >= key) {
                            return Err(err!(
                                MalformedEncoding,
                                "cbor map keys unsorted or duplicated"
                            ));
                        }
                        previous = Some(key);
                    } else {
                        keys.push(key_of(key)?);
                    }
                    at += n;
                    at += item_len(&rest[at..], depth + 1, mode)?;
                } else {
                    at += n;
                }
            }
            // In any order, but each key once (RFC 8949 section 5.6).
            keys.sort_unstable();
            ensure!(
                keys.windows(2).all(|w| w[0] != w[1]),
                MalformedEncoding,
                "cbor map key duplicated"
            );
            at
        }
        TAG => item_len(rest, depth + 1, mode)?,
        _ => match (mode, h.info) {
            // false, true and null, in either mode.
            (_, 20..=22) => 0,
            // Simple values 0 to 19 and undefined (23) in the initial byte; a
            // one-byte simple value is well formed only from 32 (RFC 8949
            // section 3.3); half, single and double floats.
            (Mode::WellFormed, 0..=19 | 23) => 0,
            (Mode::WellFormed, 24) if h.arg >= 32 => 0,
            (Mode::WellFormed, 25..=27) => 0,
            _ => {
                return Err(err!(
                    MalformedEncoding,
                    "cbor float or simple value not accepted"
                ))
            }
        },
    };
    Ok(h.len + body)
}

/// Check that `item` is exactly one well-formed, deterministic item, with
/// nothing after it.
pub fn check(item: &[u8]) -> Result<()> {
    check_with(item, Mode::Deterministic)
}

/// Check that `item` is exactly one item, read in `mode`, with nothing after
/// it.
pub fn check_with(item: &[u8], mode: Mode) -> Result<()> {
    let n = item_len(item, 0, mode)?;
    ensure!(
        n == item.len(),
        MalformedEncoding,
        "trailing bytes after cbor"
    );
    Ok(())
}

/// A decoded item, borrowing from its encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Item<'a> {
    /// An unsigned integer.
    Unsigned(u64),
    /// A negative integer `-1 - n`, holding `n`.
    Negative(u64),
    /// A byte string.
    Bytes(&'a [u8]),
    /// A text string, checked to be UTF-8.
    Text(&'a str),
    /// An array.
    Array(Seq<'a>),
    /// A map, its entries in the order the encoding has them.
    Map(Seq<'a>),
    /// A tag, and the encoding of the item it encloses.
    Tag(u64, &'a [u8]),
    /// `false` or `true`.
    Bool(bool),
    /// `null`.
    Null,
    /// Another simple value, `undefined` (23) among them. Read only in
    /// [`Mode::WellFormed`].
    Simple(u8),
    /// A floating-point number, as its big-endian half, single or double
    /// bytes, not interpreted. Read only in [`Mode::WellFormed`].
    Float(&'a [u8]),
}

impl Item<'_> {
    /// The integer, if this is one that fits in an `i64`.
    #[must_use]
    pub fn as_i64(&self) -> Option<i64> {
        match *self {
            Self::Unsigned(n) => i64::try_from(n).ok(),
            // -1 - n, which for n up to i64::MAX is the complement.
            Self::Negative(n) => i64::try_from(n).ok().map(|n| !n),
            _ => None,
        }
    }
}

/// The items of an array, or the keys and values of a map, in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Seq<'a> {
    count: usize,
    body: &'a [u8],
    mode: Mode,
}

impl<'a> Seq<'a> {
    /// How many items, or for a map how many entries.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.count
    }

    /// Whether there are none.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// The next item and its encoding, or `None` at the end. A map's
    /// entries come as a key, then its value.
    pub fn next_item(&mut self) -> Result<Option<(Item<'a>, &'a [u8])>> {
        if self.body.is_empty() {
            return Ok(None);
        }
        let (item, raw, rest) = read_with(self.body, self.mode)?;
        self.body = rest;
        Ok(Some((item, raw)))
    }
}

/// Read the deterministic item at the start of `buf`: the item, its
/// encoding, and what follows it.
pub fn read(buf: &[u8]) -> Result<(Item<'_>, &[u8], &[u8])> {
    read_with(buf, Mode::Deterministic)
}

/// [`read`], in `mode`.
pub fn read_with(buf: &[u8], mode: Mode) -> Result<(Item<'_>, &[u8], &[u8])> {
    let n = item_len(buf, 0, mode)?;
    let h = read_head(buf, mode)?;
    let content = &buf[h.len..n];
    let item = match h.major {
        UNSIGNED => Item::Unsigned(h.arg),
        NEGATIVE => Item::Negative(h.arg),
        BYTES => Item::Bytes(content),
        TEXT => match core::str::from_utf8(content) {
            Ok(s) => Item::Text(s),
            Err(_) => return malformed(),
        },
        ARRAY => Item::Array(Seq {
            count: length(h.arg)?,
            body: content,
            mode,
        }),
        MAP => Item::Map(Seq {
            count: length(h.arg)?,
            body: content,
            mode,
        }),
        TAG => Item::Tag(h.arg, content),
        _ => match h.info {
            20 => Item::Bool(false),
            21 => Item::Bool(true),
            22 => Item::Null,
            25..=27 => Item::Float(&buf[1..h.len]),
            // item_len has refused every other value outside 0..=24.
            _ => Item::Simple(h.arg as u8),
        },
    };
    Ok((item, &buf[..n], &buf[n..]))
}

/// Read exactly one deterministic item from `buf`, refusing anything after
/// it.
pub fn read_one(buf: &[u8]) -> Result<Item<'_>> {
    read_one_with(buf, Mode::Deterministic)
}

/// [`read_one`], in `mode`.
pub fn read_one_with(buf: &[u8], mode: Mode) -> Result<Item<'_>> {
    let (item, _, rest) = read_with(buf, mode)?;
    ensure!(
        rest.is_empty(),
        MalformedEncoding,
        "trailing bytes after cbor"
    );
    Ok(item)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ic_core::ErrorKind;
    use std::vec;

    fn refused(bytes: &[u8]) {
        assert_eq!(
            check(bytes).unwrap_err().kind(),
            ErrorKind::MalformedEncoding,
            "{bytes:02x?}"
        );
    }

    /// RFC 8949 appendix A's examples for the forms this writes: each
    /// encoding is the published one, and is read back as deterministic.
    #[test]
    fn integers_and_strings_match_rfc_8949_appendix_a() {
        let cases: &[(i64, &[u8])] = &[
            (0, &[0x00]),
            (1, &[0x01]),
            (10, &[0x0a]),
            (23, &[0x17]),
            (24, &[0x18, 0x18]),
            (25, &[0x18, 0x19]),
            (100, &[0x18, 0x64]),
            (1000, &[0x19, 0x03, 0xe8]),
            (1_000_000, &[0x1a, 0x00, 0x0f, 0x42, 0x40]),
            (
                1_000_000_000_000,
                &[0x1b, 0x00, 0x00, 0x00, 0xe8, 0xd4, 0xa5, 0x10, 0x00],
            ),
            (-1, &[0x20]),
            (-10, &[0x29]),
            (-100, &[0x38, 0x63]),
            (-1000, &[0x39, 0x03, 0xe7]),
        ];
        for (value, want) in cases {
            let mut e = Encoder::new();
            e.int(*value);
            let got = e.finish();
            assert_eq!(&got[..], *want, "{value}");
            check(&got).unwrap();
            assert_eq!(read_one(&got).unwrap().as_i64(), Some(*value));
        }
        let mut e = Encoder::new();
        e.unsigned(18_446_744_073_709_551_615);
        assert_eq!(
            e.finish(),
            [0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]
        );
        let mut e = Encoder::new();
        e.int(i64::MIN);
        let min = e.finish();
        assert_eq!(min, [0x3b, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
        assert_eq!(read_one(&min).unwrap().as_i64(), Some(i64::MIN));
        // -2^64, appendix A's last integer: read, but not an i64.
        let big = [0x3b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
        assert_eq!(read_one(&big).unwrap().as_i64(), None);

        let mut e = Encoder::new();
        e.bytes(&[1, 2, 3, 4]).text("IETF").text("\u{00fc}");
        e.array(3).int(1).int(2).int(3);
        e.map(2).int(1).int(2).int(3).int(4);
        e.bool(false).bool(true).null();
        assert_eq!(
            e.finish(),
            [
                0x44, 1, 2, 3, 4, 0x64, b'I', b'E', b'T', b'F', 0x62, 0xc3, 0xbc, 0x83, 1, 2, 3,
                0xa2, 1, 2, 3, 4, 0xf4, 0xf5, 0xf6
            ]
        );
    }

    #[test]
    fn non_shortest_heads_are_refused() {
        refused(&[0x18, 0x17]); // 23 in a one-byte argument
        refused(&[0x19, 0x00, 0xff]); // 255 in two bytes
        refused(&[0x1a, 0x00, 0x00, 0xff, 0xff]);
        refused(&[0x1b, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff]);
        refused(&[0x38, 0x00]); // -1 long
        refused(&[0x58, 0x01, 0xaa]); // a one-byte string, long length
        refused(&[0x98, 0x01, 0x00]); // a one-item array, long count
                                      // And their shortest forms are read.
        check(&[0x17]).unwrap();
        check(&[0x18, 0xff]).unwrap();
        check(&[0x41, 0xaa]).unwrap();
    }

    #[test]
    fn indefinite_lengths_reserved_values_floats_and_simples_are_refused() {
        refused(&[0x5f, 0x41, 0x00, 0xff]); // indefinite byte string
        refused(&[0x9f, 0x01, 0xff]); // indefinite array
        refused(&[0xbf, 0x01, 0x02, 0xff]); // indefinite map
        refused(&[0x1c]);
        refused(&[0x1d]);
        refused(&[0x1e]);
        refused(&[0xff]); // a lone break
        refused(&[0xf9, 0x3c, 0x00]); // half-precision 1.0
        refused(&[0xfa, 0x47, 0xc3, 0x50, 0x00]);
        refused(&[0xfb, 0x3f, 0xf1, 0x99, 0x99, 0x99, 0x99, 0x99, 0x9a]);
        refused(&[0xf7]); // undefined
        refused(&[0xf0]); // simple(16)
        refused(&[0xf8, 0xff]); // simple(255)
    }

    #[test]
    fn map_keys_must_be_sorted_and_distinct() {
        // {1: 0, 2: 0} is sorted; {2: 0, 1: 0} is not; {1: 0, 1: 0} repeats.
        check(&[0xa2, 0x01, 0x00, 0x02, 0x00]).unwrap();
        refused(&[0xa2, 0x02, 0x00, 0x01, 0x00]);
        refused(&[0xa2, 0x01, 0x00, 0x01, 0x00]);
        // Bytewise order of encodings: 33 (0x18 0x21) before -1 (0x20), and
        // every integer before any text.
        check(&[
            0xa4, 0x01, 0x00, 0x18, 0x21, 0x00, 0x20, 0x00, 0x61, b'a', 0x00,
        ])
        .unwrap();
        refused(&[0xa2, 0x20, 0x00, 0x18, 0x21, 0x00]);
        refused(&[0xa2, 0x61, b'a', 0x00, 0x01, 0x00]);
        // A shorter key sorts before a longer one it does not exceed:
        // h'01' (0x41 0x01) before h'0100' (0x42 0x01 0x00).
        check(&[0xa2, 0x41, 0x01, 0x00, 0x42, 0x01, 0x00, 0x00]).unwrap();
        refused(&[0xa2, 0x42, 0x01, 0x00, 0x00, 0x41, 0x01, 0x00]);
        // A map with an entry missing is truncated.
        refused(&[0xa3, 0x01, 0x00, 0x18, 0x21, 0x00]);
    }

    #[test]
    fn truncation_trailing_bytes_bad_utf8_and_depth_are_refused() {
        refused(&[]);
        refused(&[0x19, 0x01]);
        refused(&[0x43, 0x01, 0x02]);
        refused(&[0x82, 0x01]);
        refused(&[0xa1, 0x01]);
        refused(&[0xd2]);
        refused(&[0x01, 0x02]);
        refused(&[0x62, 0xc3, 0x28]);
        // A count far beyond the input is refused before it is looped over.
        refused(&[0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
        refused(&[0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);

        let mut deep = vec![0x81u8; MAX_DEPTH];
        deep.push(0x00);
        check(&deep).unwrap();
        let mut deeper = vec![0x81u8; MAX_DEPTH + 1];
        deeper.push(0x00);
        refused(&deeper);
    }

    fn lenient(bytes: &[u8]) -> Result<()> {
        check_with(bytes, Mode::WellFormed)
    }

    /// What another implementation may send: read in `WellFormed` mode, and
    /// still refused in `Deterministic` mode.
    #[test]
    fn well_formed_mode_reads_long_heads_unsorted_maps_floats_and_simples() {
        for bytes in [
            &[0x18, 0x17][..],                                       // 23, long
            &[0x1b, 0, 0, 0, 0, 0, 0, 0, 0x01],                      // 1, in eight bytes
            &[0x38, 0x00],                                           // -1, long
            &[0x58, 0x01, 0xaa],                                     // a long string length
            &[0x98, 0x01, 0x00],                                     // a long array count
            &[0xa2, 0x02, 0x00, 0x01, 0x00],                         // {2: 0, 1: 0}
            &[0xa2, 0x61, b'a', 0x00, 0x01, 0x00],                   // {"a": 0, 1: 0}
            &[0xf9, 0x3c, 0x00],                                     // 1.0, half
            &[0xfb, 0x3f, 0xf1, 0x99, 0x99, 0x99, 0x99, 0x99, 0x9a], // 1.1
            &[0xf7],                                                 // undefined
            &[0xf0],                                                 // simple(16)
            &[0xf8, 0xff],                                           // simple(255)
            &[0xd8, 0x12, 0x80],                                     // tag 18, long
        ] {
            lenient(bytes).unwrap_or_else(|e| panic!("{bytes:02x?}: {e:?}"));
            refused(bytes);
        }
        assert_eq!(
            read_one_with(&[0x18, 0x17], Mode::WellFormed)
                .unwrap()
                .as_i64(),
            Some(23)
        );
        assert_eq!(
            read_one_with(&[0xf9, 0x3c, 0x00], Mode::WellFormed).unwrap(),
            Item::Float(&[0x3c, 0x00])
        );
        assert_eq!(
            read_one_with(&[0xf7], Mode::WellFormed).unwrap(),
            Item::Simple(23)
        );
        assert_eq!(
            read_one_with(&[0xf8, 0xff], Mode::WellFormed).unwrap(),
            Item::Simple(255)
        );
        // A nested map is read in the mode of the one around it.
        let bytes = [0x81, 0xa2, 0x02, 0x00, 0x01, 0x00];
        let Item::Array(mut seq) = read_one_with(&bytes, Mode::WellFormed).unwrap() else {
            panic!("an array");
        };
        assert!(matches!(seq.next_item().unwrap().unwrap().0, Item::Map(_)));
    }

    /// What neither mode reads.
    #[test]
    fn well_formed_mode_still_refuses_duplicates_indefinite_lengths_and_overruns() {
        let refused_both = |bytes: &[u8]| {
            assert_eq!(
                lenient(bytes).unwrap_err().kind(),
                ErrorKind::MalformedEncoding,
                "{bytes:02x?}"
            );
            refused(bytes);
        };
        refused_both(&[0xa2, 0x01, 0x00, 0x01, 0x00]); // {1: 0, 1: 0}
        refused_both(&[0xa2, 0x01, 0x00, 0x18, 0x01, 0x00]); // 1, then 1 written long
        refused_both(&[0xa2, 0x61, b'a', 0x00, 0x78, 0x01, b'a', 0x00]); // "a" twice
        refused_both(&[0xa3, 0x02, 0x00, 0x01, 0x00, 0x02, 0x01]); // 2 twice, apart
        refused_both(&[0x5f, 0x41, 0x00, 0xff]);
        refused_both(&[0x9f, 0x01, 0xff]);
        refused_both(&[0xbf, 0x01, 0x02, 0xff]);
        refused_both(&[0x1c]);
        refused_both(&[0xff]);
        refused_both(&[0xf8, 0x10]); // a one-byte simple value under 32
        refused_both(&[0x19, 0x01]);
        refused_both(&[0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
        refused_both(&[0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
        refused_both(&[0x62, 0xc3, 0x28]);
        refused_both(&[0x01, 0x02]);
        refused_both(&[0xf9, 0x3c]);
        let mut deep = vec![0x81u8; MAX_DEPTH];
        deep.push(0x00);
        lenient(&deep).unwrap();
        let mut deeper = vec![0x81u8; MAX_DEPTH + 1];
        deeper.push(0x00);
        refused_both(&deeper);
    }

    #[test]
    fn sequences_read_in_order() {
        let mut e = Encoder::new();
        e.array(3).int(-7).bytes(b"ab").map(1).text("k").null();
        let bytes = e.finish();
        let Item::Array(mut seq) = read_one(&bytes).unwrap() else {
            panic!("an array");
        };
        assert_eq!(seq.len(), 3);
        assert_eq!(seq.next_item().unwrap().unwrap().0.as_i64(), Some(-7));
        assert_eq!(seq.next_item().unwrap().unwrap().0, Item::Bytes(b"ab"));
        let (Item::Map(mut map), raw) = seq.next_item().unwrap().unwrap() else {
            panic!("a map");
        };
        assert_eq!(raw, [0xa1, 0x61, b'k', 0xf6]);
        assert_eq!(map.next_item().unwrap().unwrap().0, Item::Text("k"));
        assert_eq!(map.next_item().unwrap().unwrap().0, Item::Null);
        assert!(map.next_item().unwrap().is_none());
        assert!(seq.next_item().unwrap().is_none());
    }
}

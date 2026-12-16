# SHA-1 collision detection: test data

Read by `crates/ic-hash/src/sha1dc/tests.rs`. The table at the end gives each file's SHA-256.

## From sha1collisiondetection

Marc Stevens and Dan Shumow's reference, https://github.com/cr-marcstevens/sha1collisiondetection,
at commit `a06f1adbe5522f3c939cd6a3f13d5ec7f4c1a988` (2025-10-30), MIT License. These files come
from its `test/` directory.

- `shattered-1-prefix.bin` and `shattered-2-prefix.bin`: the first 320 bytes of
  `shattered-1.pdf` and `shattered-2.pdf`. These are the SHAttered identical-prefix collision
  (Stevens, Bursztein, Karpman, Albertini, Markov, CRYPTO 2017). The PDFs differ only in bytes 192
  to 319, so the 320-byte prefixes already collide. The whole PDFs are 422,435 bytes each, and
  Python's hashlib gives both the published SHA-1, `38762cf7f55934b34d179ae6a4c80cadccbb7f0a`.
  Only the prefixes are kept.
- `sha-mbles-1.bin` and `sha-mbles-2.bin`: the SHA-1 is a Shambles chosen-prefix collision
  (Leurent and Peyrin, USENIX Security 2020), whole. They are 640 bytes each, and hashlib gives
  both the SHA-1 `8ac60ba76f1999a1ab70223f225aefdc78d4ddc0`.
- `sha1_reducedsha_coll.bin`: the reference's collision of reduced-step SHA-1. Its Makefile
  expects the detecting hash to give the plain digest `a56374e1cf4c3746499bc7c0acb39498ad2ee185`,
  with a detection only when reduced-step collisions are looked for.

## Written from the reference

`ubc.bin` is the reference's own output. To make it:

1. `scripts/gen-sha1dc.py` reads the reference's `lib/ubc_check.c` and writes `terms.c`. That
   file holds each of the filter's 111 conditions (93 one-line, 18 blocks) as its own C
   statement, copying the reference's expression text.
2. `scripts/sha1dc-ubc-vectors.c` is compiled with gcc 14.2.0 (Debian) against `terms.c` and the
   reference's unmodified `lib/ubc_check.c`.
3. For 512 expanded messages drawn from splitmix64 seeded with 20261215, it writes each
   condition's value and then the reference's whole `ubc_check`, as 112 little-endian `u32`s per
   message.

The test draws the same messages and compares both.

## Written by OpenSSL

`lengths.txt` holds the SHA-1 of the inputs of 0 to 299 bytes that the test builds (byte `i` of the
length-`n` input is `(7i + n) mod 256`). Python's hashlib computed them, on OpenSSL 1.1.1t.

## Not files

The test source uses [FIPS 180-2 appendix A.1 through A.3](https://csrc.nist.gov/files/pubs/fips/180-2/final/docs/fips180-2.pdf#page=30).
The inputs are "abc", the 448-bit two-block message, and one million "a"s.

## Hashes

| file | SHA-256 |
|---|---|
| `shattered-1-prefix.bin` | `cac8644dba1a9aef70cc268f3794036a2be5b5107109ad742247858fd1a36990` |
| `shattered-2-prefix.bin` | `842a2c7d2f85b25998d5e43fcced0ba3ca570ee0d36bedb23a815d79e614f646` |
| `sha-mbles-1.bin` | `3ead211681cec93d265c8ac123dd062e105408cebf82fa6e2b126f4f40bcb88c` |
| `sha-mbles-2.bin` | `208feafe1c6a95c73f662514ac48761f25e1f3b74922521a98d9ce287f4a2197` |
| `sha1_reducedsha_coll.bin` | `f238052907fa3ce28e550806a61f30a73b3394185e63c290439053bef45b3216` |
| `ubc.bin` | `ed505bc704d4483a3487441222827d528ada9a62465bcc3f7af1a64a56dd29f9` |
| `lengths.txt` | `54d325d0bc7a21f46d4d7beee08106e4413f36812bc8ba42824f7272dd84f460` |

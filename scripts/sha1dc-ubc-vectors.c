/*
 * Vectors for ic_hash::sha1dc's filter, from the reference itself.
 *
 * Build against sha1collisiondetection's lib/ (commit a06f1ad), with the
 * terms.c that scripts/gen-sha1dc.py writes from the same lib:
 *
 *   gcc -O1 -I lib sha1dc-ubc-vectors.c terms.c lib/ubc_check.c -o v
 *   ./v > crates/ic-hash/testdata/sha1dc-ubc.bin
 *
 * For each of 512 expanded messages drawn from splitmix64 seeded with
 * 20261215, writes every one of the 111 conditions (93 lines, 18 blocks) on its own (terms.c),
 * then the reference's unmodified ubc_check, as little-endian u32s. The
 * Rust test draws the same messages and compares.
 */
#include <stdint.h>
#include <stdio.h>
#include "ubc_check.h"

void ubc_terms(const uint32_t W[80], uint32_t out[111]);

static uint64_t s = 20261215;
static uint64_t next(void) {
	uint64_t z = (s += 0x9E3779B97F4A7C15ull);
	z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
	z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
	return z ^ (z >> 31);
}

static void put(uint32_t x) {
	unsigned char b[4] = { x, x >> 8, x >> 16, x >> 24 };
	fwrite(b, 1, 4, stdout);
}

int main(void) {
	uint32_t W[80], t[111], mask[1];
	for (int n = 0; n < 512; n++) {
		for (int i = 0; i < 80; i++)
			W[i] = (uint32_t)next();
		ubc_terms(W, t);
		ubc_check(W, mask);
		for (int i = 0; i < 111; i++)
			put(t[i]);
		put(mask[0]);
	}
	return 0;
}

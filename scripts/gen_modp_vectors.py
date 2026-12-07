"""Check the RFC 3526 MODP primes and generate
crates/ic-rsa/tests/data/modp-python-crosscheck.json.

    python scripts/gen_modp_vectors.py rfc3526.txt > crates/ic-rsa/tests/data/modp-python-crosscheck.json

The argument is RFC 3526's text, https://www.rfc-editor.org/rfc/rfc3526.txt,
checked against the SHA-256 below (fetched 2026-12-07). Nothing here uses
IronCrypto code. Before writing anything, for each of groups 14 to 18
(MODP-2048 to MODP-8192) the script:

1. takes the prime's hex as printed in sections 3 to 7 of the RFC;
2. derives the prime again from the formula the RFC prints above it,
   p = 2^n - 2^(n-64) - 1 + 2^64 * ([2^(n-130) pi] + k), with the RFC's k and
   with pi computed here by Machin's formula in integer fixed point, and
   checks the two are equal byte for byte;
3. checks that p and q = (p - 1) / 2 are probable primes (Miller-Rabin, 24
   rounds each), that p = 7 mod 8, and that 2^q = 1 mod p.

The values written are cross-checks, not published vectors: public keys
2^x mod p, a shared secret, and subgroup verdicts y^q = 1 mod p, all from
CPython's own `pow`, an implementation that shares nothing with `ic-rsa`'s
Montgomery code. The private keys and candidate public values are SHA-256 of
fixed labels, chosen here. NIST publishes no shared secret for any MODP
group; its MODP-2048 key-generation and key-verification samples are in
crates/ic-rsa/tests/data/modp2048-acvp-safeprimes.json.
"""

import hashlib
import json
import random
import re
import sys

RFC_SHA256 = "6c95b231eb1c2d9ffa480efbe3ae53477231271f3438570a3af370b2aa4a968b"

# n: (group, RFC 3526 section, k, private-key bytes)
GROUPS = {
    2048: (14, 3, 124476, 32),
    3072: (15, 4, 1690314, 40),
    4096: (16, 5, 240904, 48),
    6144: (17, 6, 929484, 56),
    8192: (18, 7, 4743158, 64),
}

GUARD = 64


def rfc_primes(text):
    """The hex blocks between "hexadecimal value is" and "generator is"."""
    blocks, cur = {}, None
    for line in text.splitlines():
        if "hexadecimal value is" in line:
            cur = []
        elif cur is not None and "generator is" in line:
            h = "".join(cur)
            blocks[len(h) * 4] = int(h, 16)
            cur = None
        elif cur is not None:
            s = line.strip()
            if s and re.fullmatch(r"[0-9A-F ]+", s):
                cur.append(s.replace(" ", ""))
    return blocks


def arctan_inv(x, one):
    """arctan(1/x) * one by its series, in integer fixed point."""
    total = term = one // x
    x2, n, sign = x * x, 1, -1
    while term:
        term //= x2
        total += sign * (term // (2 * n + 1))
        sign, n = -sign, n + 1
    return total


def floor_two_pow_times_pi(m):
    one = 1 << (m + GUARD)
    return (16 * arctan_inv(5, one) - 4 * arctan_inv(239, one)) >> GUARD


def probable_prime(n, rounds=24):
    for s in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % s == 0:
            return n == s
    d, r = n - 1, 0
    while d % 2 == 0:
        d, r = d // 2, r + 1
    rng = random.Random(3526)
    for _ in range(rounds):
        x = pow(rng.randrange(2, n - 1), d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def stream(label, nbytes):
    """SHA-256 in counter mode over a label."""
    out = b""
    i = 0
    while len(out) < nbytes:
        out += hashlib.sha256(label + i.to_bytes(4, "big")).digest()
        i += 1
    return out[:nbytes]


def hexn(v, k):
    return v.to_bytes(k, "big").hex()


def main():
    sys.stdout.reconfigure(newline="\n")
    raw = open(sys.argv[1], "rb").read()
    assert hashlib.sha256(raw).hexdigest() == RFC_SHA256, "not the RFC text checked"
    printed = rfc_primes(raw.decode("ascii"))
    out = {
        "source": "scripts/gen_modp_vectors.py: CPython's built-in pow, no IronCrypto code",
        "note": "A cross-check against an independent implementation, not a published vector. "
        "Per group: two private keys (SHA-256 of a label, top bit set), their public keys "
        "2^x mod p, the shared secret, and candidate public values with CPython's verdict "
        "on 2 <= y <= p - 2 and y^q = 1 mod p.",
        "groups": [],
    }
    for n, (group, section, k, xlen) in GROUPS.items():
        p = printed[n]
        derived = 2**n - 2 ** (n - 64) - 1 + 2**64 * (floor_two_pow_times_pi(n - 130) + k)
        assert derived == p, f"group {group}: the formula and the printed hex differ"
        q = (p - 1) // 2
        assert p % 8 == 7 and pow(2, q, p) == 1
        assert probable_prime(p) and probable_prime(q), f"group {group}: not a safe prime"
        size = n // 8

        label = f"ironcrypto/modp-{n}".encode()
        xa = bytearray(stream(label + b"/a", xlen))
        xb = bytearray(stream(label + b"/b", xlen))
        xa[0] |= 0x80
        xb[0] |= 0x80
        ia, ib = int.from_bytes(xa, "big"), int.from_bytes(xb, "big")
        ya, yb = pow(2, ia, p), pow(2, ib, p)
        z = pow(yb, ia, p)
        assert z == pow(ya, ib, p)

        def verdict(y):
            return 2 <= y <= p - 2 and pow(y, q, p) == 1

        candidates = [4, p - 2, next(v for v in range(3, 100) if pow(v, q, p) != 1)]
        # Random values below p until there are two members and two non-members.
        members = non_members = 0
        i = 0
        while members < 2 or non_members < 2:
            y = int.from_bytes(stream(label + b"/y" + bytes([i]), size), "big") % p
            i += 1
            if verdict(y):
                if members == 2:
                    continue
                members += 1
            else:
                if non_members == 2:
                    continue
                non_members += 1
            candidates.append(y)
        out["groups"].append(
            {
                "group": f"modp-{n}",
                "rfc3526Group": group,
                "xA": xa.hex(),
                "xB": xb.hex(),
                "yA": hexn(ya, size),
                "yB": hexn(yb, size),
                "z": hexn(z, size),
                "candidates": [{"y": hexn(y, size), "valid": verdict(y)} for y in candidates],
            }
        )
        print(f"MODP-{n} (group {group}): formula = RFC hex, safe prime", file=sys.stderr)
    json.dump(out, sys.stdout, indent=1)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()

"""Known answers for the ML-KEM-1024 + FrodoKEM-1344-SHAKE + ECDH P-384 hybrid.

    python -I scripts/gen_hybrid_kem_vectors.py <kat-dir> testvectors \
        > testvectors/mlkem1024-frodokem1344-ecdh-p384.json

Nobody publishes vectors for this combination, so these are made by
independent transcription: the combiner is written here from the text of
NIST SP 800-227 section 4.6.2 and SP 800-56C Rev. 2 section 4.1, not from the
Rust code, and is fed component values taken from published vectors:

- ML-KEM-1024: ACVP ML-KEM-encapDecap-FIPS203 encapsulation cases, as
  testvectors/ml-kem-1024-encap.json holds them (ek, c, and the shared
  secret k).
- FrodoKEM-1344-SHAKE: the designers' PQCkemKAT_43088_shake.rsp
  (microsoft/PQCrypto-LWEKE at 6f92cb7bb5e1a060c8b40913a003ed0aa63bd080,
  FrodoKEM/KAT/), pinned by SHA-256 below: pk, ct and ss of counts 0 to 2.
  <kat-dir> holds it, under its own name or with "FrodoKEM_KAT_" in front.
- ECDH P-384: Project Wycheproof's ecdh_secp384r1_ecpoint_test.json cases,
  as testvectors/wycheproof-ecdh.json holds them. The case's public point
  is the recipient's static key (the hybrid's ek_p384), its private key the
  sender's ephemeral scalar, and its shared x-coordinate Z. The ciphertext,
  the ephemeral public key, is not in Wycheproof, so it is computed here as
  private * G on P-384 with the parameters of SP 800-186 section 3.2.1.4;
  the arithmetic is checked first (G on the curve, n * G the identity, and
  private * public reproducing Wycheproof's Z). With the ephemeral scalar
  known, the Rust test runs the whole encapsulation against these values,
  not only the combiner.

The combiner (SP 800-227 equation (14) with t = 3, the KDM the one-step KDF
of SP 800-56C Rev. 2 with Option 1, H = SHA-512, L = 256 bits):

    K = the first 32 bytes of SHA-512(00000001 || Z || ss_mlkem || ss_frodo || FixedInfo)
    FixedInfo = ct_p384 || ct_mlkem || ct_frodo || ek_p384 || ek_mlkem || ek_frodo || label

Every field has a fixed length, so the concatenation is unambiguous. The
order is IronCrypto's choice: SP 800-227 sets none, and ECDH's secret first
follows SP 800-56C Rev. 2's hybrid form Z' = Z || T.

The output also carries one "selftest" case, the same combiner over fixed
byte patterns, whose answer the Rust self-test holds as a constant.

Standard library only.
"""

import hashlib
import json
import os
import sys

LABEL = b"IronCrypto ML-KEM-1024+FrodoKEM-1344-SHAKE+ECDH-P-384 v1"

KAT_NAME = "PQCkemKAT_43088_shake.rsp"
KAT_SHA256 = "05cdb3dad681f448da3b86eaa8404e6555593199b4311b6738fcfabf79f288dd"
KAT_SOURCE = ("https://github.com/microsoft/PQCrypto-LWEKE commit "
              "6f92cb7bb5e1a060c8b40913a003ed0aa63bd080, FrodoKEM/KAT/" + KAT_NAME)

# Sizes: FIPS 203 Table 3 (ML-KEM-1024), draft-longa-cfrg-frodokem-04 Table 6
# (FrodoKEM-1344), SEC 1 uncompressed points and field elements on P-384.
EK_MLKEM, CT_MLKEM, SS_MLKEM = 1568, 1568, 32
PK_FRODO, CT_FRODO, SS_FRODO = 21520, 21696, 32
POINT, Z_LEN = 97, 48

# P-384, SP 800-186 section 3.2.1.4.
P = 2**384 - 2**128 - 2**96 + 2**32 - 1
A = P - 3
B = int("b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875a"
        "c656398d8a2ed19d2a85c8edd3ec2aef", 16)
GX = int("aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a38"
         "5502f25dbf55296c3a545e3872760ab7", 16)
GY = int("3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c0"
         "0a60b1ce1d7e819d7a431d7c90ea0e5f", 16)
N = int("ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf"
        "581a0db248b0a77aecec196accc52973", 16)

# Which cases: ML-KEM encapsulation cases 0 to 2, FrodoKEM counts 0 to 2,
# and three valid P-384 cases, one ordinary and two whose Z begins with zero
# bytes or is p - 1, so the fixed-length encoding of Z is exercised.
MLKEM_CASES = [0, 1, 2]
FRODO_COUNTS = [0, 1, 2]
P384_COMMENTS = [
    "normal case",
    "shared secret has x-coordinate that satisfies x**2 = 0",
    "shared secret has x-coordinate p-1",
]


def on_curve(pt):
    x, y = pt
    return (y * y - (x * x * x + A * x + B)) % P == 0


def add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    (x1, y1), (x2, y2) = p1, p2
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if p1 == p2:
        lam = (3 * x1 * x1 + A) * pow(2 * y1, P - 2, P) % P
    else:
        lam = (y2 - y1) * pow(x2 - x1, P - 2, P) % P
    x3 = (lam * lam - x1 - x2) % P
    return x3, (lam * (x1 - x3) - y1) % P


def mul(k, pt):
    acc = None
    while k:
        if k & 1:
            acc = add(acc, pt)
        pt = add(pt, pt)
        k >>= 1
    return acc


def encode(pt):
    return b"\x04" + pt[0].to_bytes(48, "big") + pt[1].to_bytes(48, "big")


def decode(raw):
    if len(raw) != POINT or raw[0] != 4:
        raise SystemExit("not an uncompressed P-384 point")
    pt = int.from_bytes(raw[1:49], "big"), int.from_bytes(raw[49:], "big")
    if not (pt[0] < P and pt[1] < P and on_curve(pt)):
        raise SystemExit("not a point on P-384")
    return pt


def combine(z, ss_mlkem, ss_frodo, ct_p384, ct_mlkem, ct_frodo, ek_p384, ek_mlkem, ek_frodo):
    """SP 800-227 (14) with SP 800-56C Rev. 2 one-step KDF, Option 1, SHA-512."""
    for value, n in ((z, Z_LEN), (ss_mlkem, SS_MLKEM), (ss_frodo, SS_FRODO),
                     (ct_p384, POINT), (ct_mlkem, CT_MLKEM), (ct_frodo, CT_FRODO),
                     (ek_p384, POINT), (ek_mlkem, EK_MLKEM), (ek_frodo, PK_FRODO)):
        if len(value) != n:
            raise SystemExit(f"a field is {len(value)} bytes, not {n}")
    shared = z + ss_mlkem + ss_frodo
    fixed_info = ct_p384 + ct_mlkem + ct_frodo + ek_p384 + ek_mlkem + ek_frodo + LABEL
    counter = (1).to_bytes(4, "big")
    # L = 256 <= 512 = H_outputBits, so reps = 1 and K is K(1) cut to 256 bits.
    return hashlib.sha512(counter + shared + fixed_info).digest()[:32]


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def read_kat(directory):
    for candidate in (KAT_NAME, "FrodoKEM_KAT_" + KAT_NAME):
        path = os.path.join(directory, candidate)
        if os.path.exists(path):
            with open(path, "rb") as f:
                raw = f.read()
            digest = hashlib.sha256(raw).hexdigest()
            if digest != KAT_SHA256:
                raise SystemExit(f"{path}: SHA-256 {digest} is not the pinned {KAT_SHA256}")
            return raw.decode("ascii")
    raise SystemExit(f"{KAT_NAME} not found in {directory}")


def parse_kat(text):
    cases, record = {}, {}
    for line in text.splitlines()[1:] + [""]:
        line = line.strip()
        if not line:
            if record:
                cases[int(record["count"])] = record
                record = {}
            continue
        key, value = (part.strip() for part in line.split("=", 1))
        record[key] = value
    return cases


def read_json(directory, name):
    path = os.path.join(directory, name)
    with open(path, "rb") as f:
        raw = f.read()
    return json.loads(raw.decode("utf-8")), hashlib.sha256(raw).hexdigest()


def unhex(s):
    return bytes.fromhex("".join(s.split()))


def pattern(n, mul_, add_):
    return bytes((i * mul_ + add_) & 0xFF for i in range(n))


def main():
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    kat_dir, vectors = sys.argv[1], sys.argv[2]

    # The curve arithmetic, before anything relies on it.
    g = (GX, GY)
    if not on_curve(g) or mul(N, g) is not None:
        raise SystemExit("P-384 parameters do not check")

    frodo = parse_kat(read_kat(kat_dir))
    mlkem, mlkem_sha = read_json(vectors, "ml-kem-1024-encap.json")
    ecdh, ecdh_sha = read_json(vectors, "wycheproof-ecdh.json")
    if mlkem["algorithm"] != "ml-kem-1024":
        raise SystemExit("ml-kem-1024-encap.json is not ML-KEM-1024")

    p384 = []
    for comment in P384_COMMENTS:
        hits = [(i, c) for i, c in enumerate(ecdh["cases"])
                if c["curve"] == "P-384" and c["comment"] == comment and c["result"] == "valid"]
        if len(hits) != 1:
            raise SystemExit(f"P-384 case {comment!r}: {len(hits)} matches")
        p384.append(hits[0])

    cases = []
    for m_idx, f_count, (e_idx, e) in zip(MLKEM_CASES, FRODO_COUNTS, p384):
        m = mlkem["cases"][m_idx]
        ek_mlkem, ct_mlkem, ss_mlkem = unhex(m["ek"]), unhex(m["c"]), unhex(m["k"])
        f = frodo[f_count]
        ek_frodo, ct_frodo, ss_frodo = unhex(f["pk"]), unhex(f["ct"]), unhex(f["ss"])

        d = int(e["private"], 16)
        if not 0 < d < N:
            raise SystemExit(f"P-384 case {e_idx}: private key out of range")
        ek_p384 = unhex(e["public"])
        shared = mul(d, decode(ek_p384))
        z = shared[0].to_bytes(Z_LEN, "big")
        if z != unhex(e["shared"]).rjust(Z_LEN, b"\x00"):
            raise SystemExit(f"P-384 case {e_idx}: d * public is not Wycheproof's Z")
        ct_p384 = encode(mul(d, g))

        key = combine(z, ss_mlkem, ss_frodo, ct_p384, ct_mlkem, ct_frodo,
                      ek_p384, ek_mlkem, ek_frodo)
        cases.append({
            "mlkem_case": str(m_idx),
            "mlkem_ek_sha256": sha256(ek_mlkem),
            "mlkem_ct_sha256": sha256(ct_mlkem),
            "ss_mlkem": ss_mlkem.hex(),
            "frodo_count": str(f_count),
            "frodo_pk_sha256": sha256(ek_frodo),
            "frodo_ct_sha256": sha256(ct_frodo),
            "ss_frodo": ss_frodo.hex(),
            "p384_case": str(e_idx),
            "p384_comment": e["comment"],
            "p384_ephemeral": d.to_bytes(48, "big").hex(),
            "ek_p384": ek_p384.hex(),
            "ct_p384": ct_p384.hex(),
            "z": z.hex(),
            "key": key.hex(),
        })

    # The self-test's case: every field a fixed byte pattern of its length.
    st = {
        "z": pattern(Z_LEN, 3, 1), "ss_mlkem": pattern(SS_MLKEM, 5, 2),
        "ss_frodo": pattern(SS_FRODO, 7, 3), "ct_p384": pattern(POINT, 11, 4),
        "ct_mlkem": pattern(CT_MLKEM, 13, 5), "ct_frodo": pattern(CT_FRODO, 17, 6),
        "ek_p384": pattern(POINT, 19, 7), "ek_mlkem": pattern(EK_MLKEM, 23, 8),
        "ek_frodo": pattern(PK_FRODO, 29, 9),
    }
    selftest = combine(st["z"], st["ss_mlkem"], st["ss_frodo"], st["ct_p384"], st["ct_mlkem"],
                       st["ct_frodo"], st["ek_p384"], st["ek_mlkem"], st["ek_frodo"])

    json.dump({
        "algorithm": "mlkem1024-frodokem1344-ecdh-p384",
        "source": "Independent transcription by scripts/gen_hybrid_kem_vectors.py of the "
                  "SP 800-227 section 4.6.2 combiner (equation (14), t = 3) with the SP 800-56C "
                  "Rev. 2 one-step KDF, Option 1, SHA-512, 32 bytes, over component values from "
                  "published vectors: ML-KEM-1024 from testvectors/ml-kem-1024-encap.json "
                  f"(ACVP; SHA-256 {mlkem_sha}), FrodoKEM-1344-SHAKE from {KAT_SOURCE} "
                  f"(SHA-256 {KAT_SHA256}), ECDH P-384 from testvectors/wycheproof-ecdh.json "
                  f"(Wycheproof; SHA-256 {ecdh_sha}), Wycheproof's public key the recipient's, "
                  "its private key the sender's ephemeral scalar, and the P-384 ciphertext "
                  "computed from that scalar.",
        "combiner": "K = SHA-512(00000001 || Z || ss_mlkem || ss_frodo || FixedInfo)[0..32], "
                    "FixedInfo = ct_p384 || ct_mlkem || ct_frodo || ek_p384 || ek_mlkem || "
                    "ek_frodo || label",
        "label": LABEL.hex(),
        "cases": cases,
        "selftest": {
            "patterns": "byte i of each field is (i * m + a) mod 256: z 3,1; ss_mlkem 5,2; "
                        "ss_frodo 7,3; ct_p384 11,4; ct_mlkem 13,5; ct_frodo 17,6; ek_p384 19,7; "
                        "ek_mlkem 23,8; ek_frodo 29,9",
            "key": selftest.hex(),
        },
    }, sys.stdout, indent=1)
    print()
    print(f"{len(cases)} cases", file=sys.stderr)


if __name__ == "__main__":
    main()

"""Reduce the FrodoKEM-1344 known-answer files to this repository's vector format.

    python -I scripts/gen_frodokem_vectors.py <kat-dir> shake > testvectors/frodokem-1344-shake.json
    python -I scripts/gen_frodokem_vectors.py <kat-dir> aes > testvectors/frodokem-1344-aes.json

<kat-dir> holds the designers' KAT files for FrodoKEM-1344, as downloaded from
https://github.com/microsoft/PQCrypto-LWEKE at commit
6f92cb7bb5e1a060c8b40913a003ed0aa63bd080 (FrodoKEM/KAT/):

- PQCkemKAT_43088_shake.rsp, FrodoKEM-1344-SHAKE;
- PQCkemKAT_43088.rsp, FrodoKEM-1344-AES.

Each is checked against the SHA-256 below and refused if it differs. The script
accepts either the file's own name or the name with "FrodoKEM_KAT_" in front,
which is how a download that keeps the repository path flattens it.

The files are 17 MB each, because each of their 100 cases carries a 43,088-byte
secret key, a 21,520-byte public key and a 21,696-byte ciphertext in hex. So
they are not committed. What is kept, for every case, is what reproduces it:
the 48-byte DRBG seed in full; SHA-256 of the public key, the secret key and
the ciphertext; and the 32-byte shared secret in full. A test seeds NIST's
CTR_DRBG with the seed, runs key generation, encapsulation and decapsulation,
and compares all four. The ignored test `full_kat_files` in
crates/ic-frodokem/tests/kat.rs compares every byte, given the files.

Nothing here computes a cryptographic value other than SHA-256 of the given
bytes.
"""

import hashlib
import json
import os
import sys

SOURCE = ("https://github.com/microsoft/PQCrypto-LWEKE commit "
          "6f92cb7bb5e1a060c8b40913a003ed0aa63bd080, FrodoKEM/KAT/")

VARIANTS = {
    "shake": ("PQCkemKAT_43088_shake.rsp", "frodokem-1344-shake", "FrodoKEM-1344-SHAKE",
              "05cdb3dad681f448da3b86eaa8404e6555593199b4311b6738fcfabf79f288dd"),
    "aes": ("PQCkemKAT_43088.rsp", "frodokem-1344-aes", "FrodoKEM-1344-AES",
            "1c866df7985ef3e3ca1402d046778d49c643ec584b8bf25b30baf7a34bcdde34"),
}

# Table 6 of draft-longa-cfrg-frodokem-03 (identical in -04).
LENGTHS = {"seed": 48, "pk": 21520, "sk": 43088, "ct": 21696, "ss": 32}


def read(directory, name, pinned):
    for candidate in (name, "FrodoKEM_KAT_" + name):
        path = os.path.join(directory, candidate)
        if os.path.exists(path):
            with open(path, "rb") as f:
                raw = f.read()
            digest = hashlib.sha256(raw).hexdigest()
            if digest != pinned:
                raise SystemExit(f"{path}: SHA-256 {digest} is not the pinned file {pinned}")
            return raw.decode("ascii")
    raise SystemExit(f"{name} not found in {directory}")


def parse(text, title):
    lines = text.splitlines()
    if lines[0].strip() != "# " + title:
        raise SystemExit(f"the file's title is {lines[0]!r}, not '# {title}'")
    cases, record = [], {}
    for line in lines[1:] + [""]:
        line = line.strip()
        if not line:
            if record:
                cases.append(record)
                record = {}
            continue
        key, value = (part.strip() for part in line.split("=", 1))
        if key in record:
            raise SystemExit(f"case {record.get('count')}: {key} twice")
        record[key] = value
    return cases


def main():
    if len(sys.argv) != 3 or sys.argv[2] not in VARIANTS:
        raise SystemExit(__doc__)
    name, algorithm, title, pinned = VARIANTS[sys.argv[2]]
    cases = parse(read(sys.argv[1], name, pinned), title)
    if [c["count"] for c in cases] != [str(i) for i in range(100)]:
        raise SystemExit("expected counts 0 to 99, in order")
    out = []
    for c in cases:
        if set(c) != {"count", *LENGTHS}:
            raise SystemExit(f"case {c['count']}: fields {sorted(c)}")
        raw = {k: bytes.fromhex(c[k]) for k in LENGTHS}
        for k, n in LENGTHS.items():
            if len(raw[k]) != n:
                raise SystemExit(f"case {c['count']}: {k} is {len(raw[k])} bytes, not {n}")
        out.append({
            "count": c["count"],
            "seed": raw["seed"].hex(),
            "pk_sha256": hashlib.sha256(raw["pk"]).hexdigest(),
            "sk_sha256": hashlib.sha256(raw["sk"]).hexdigest(),
            "ct_sha256": hashlib.sha256(raw["ct"]).hexdigest(),
            "ss": raw["ss"].hex(),
        })
    json.dump({
        "algorithm": algorithm,
        "source": f"{SOURCE}{name} (SHA-256 {pinned}), every case, reduced by "
                  "scripts/gen_frodokem_vectors.py: the DRBG seed and shared secret in full, "
                  "SHA-256 of the public key, secret key and ciphertext.",
        "cases": out,
    }, sys.stdout, indent=1)
    print()
    print(f"{len(out)} cases", file=sys.stderr)


if __name__ == "__main__":
    main()

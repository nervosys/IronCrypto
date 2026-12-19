"""Reduce the FrodoKEM and eFrodoKEM known-answer files to this repository's vector format.

    python -I scripts/gen_frodokem_vectors.py <kat-dir> <set> > testvectors/<algorithm>.json

<set> is one of the keys of VARIANTS below, such as 1344-shake or e640-aes;
<algorithm> is the set's ontology identifier, such as frodokem-1344-shake or
efrodokem-640-aes, which the script prints to stderr. With <set> "all", every
set is written to the directory given as a third argument:

    python -I scripts/gen_frodokem_vectors.py <kat-dir> all testvectors

<kat-dir> holds the designers' KAT files, as downloaded from
https://github.com/microsoft/PQCrypto-LWEKE at commit
6f92cb7bb5e1a060c8b40913a003ed0aa63bd080: FrodoKEM/KAT/ for the salted
FrodoKEM sets and eFrodoKEM/KAT/ for the ephemeral ones. The two directories
use the same file names (the eFrodoKEM files even carry the same
"# FrodoKEM-..." title line), so the files are looked for with
"FrodoKEM_KAT_" or "eFrodoKEM_KAT_" in front, which is how a download that
keeps the repository path flattens them; a FrodoKEM file is also accepted
under its own name. Each is checked against the SHA-256 below and refused if
it differs, so one can never stand in for the other.

The files are 8 to 17 MB each, because each of their 100 cases carries a
secret key, a public key and a ciphertext in hex. So they are not committed.
What is kept, for every case, is what reproduces it: the 48-byte DRBG seed in
full; SHA-256 of the public key, the secret key and the ciphertext; and the
shared secret in full. A test seeds NIST's CTR_DRBG with the seed, runs key
generation, encapsulation and decapsulation, and compares all four. The
ignored test `full_kat_files` in crates/ic-frodokem/tests/kat.rs compares
every byte, given the files.

Nothing here computes a cryptographic value other than SHA-256 of the given
bytes.
"""

import hashlib
import json
import os
import sys

SOURCE = "https://github.com/microsoft/PQCrypto-LWEKE commit 6f92cb7bb5e1a060c8b40913a003ed0aa63bd080, "

# Table 6 of draft-longa-cfrg-frodokem-03 (identical in -04): secret key,
# public key, FrodoKEM ciphertext, eFrodoKEM ciphertext, shared secret.
SIZES = {
    "640": (19888, 9616, 9752, 9720, 16),
    "976": (31296, 15632, 15792, 15744, 24),
    "1344": (43088, 21520, 21696, 21632, 32),
}

# set: (directory, file, title, SHA-256 of the file)
VARIANTS = {
    "640-shake": ("FrodoKEM", "PQCkemKAT_19888_shake.rsp", "FrodoKEM-640-SHAKE",
                  "712ed35063d8b8329f610c42d6e3037cd1c24346f85f21651e927d6cb7057b0d"),
    "640-aes": ("FrodoKEM", "PQCkemKAT_19888.rsp", "FrodoKEM-640-AES",
                "ed46a5054b2dca53d60df524ffe3a7f8dfbee58c12ea6465a8ef7d59f8c2fbf4"),
    "976-shake": ("FrodoKEM", "PQCkemKAT_31296_shake.rsp", "FrodoKEM-976-SHAKE",
                  "e29858b32dbd88f926e2a45d3d464812642e1df7cd45fcf9c3db4b4c683f45f0"),
    "976-aes": ("FrodoKEM", "PQCkemKAT_31296.rsp", "FrodoKEM-976-AES",
                "d1bc19050269a99bfa84038ad466688428ebc98417ba35b48a06f3c05aefc9bd"),
    "1344-shake": ("FrodoKEM", "PQCkemKAT_43088_shake.rsp", "FrodoKEM-1344-SHAKE",
                   "05cdb3dad681f448da3b86eaa8404e6555593199b4311b6738fcfabf79f288dd"),
    "1344-aes": ("FrodoKEM", "PQCkemKAT_43088.rsp", "FrodoKEM-1344-AES",
                 "1c866df7985ef3e3ca1402d046778d49c643ec584b8bf25b30baf7a34bcdde34"),
    "e640-shake": ("eFrodoKEM", "PQCkemKAT_19888_shake.rsp", "FrodoKEM-640-SHAKE",
                   "604a10cfc871dfaed9cb5b057c644ab03b16852cea7f39bc7f9831513b5b1cfa"),
    "e640-aes": ("eFrodoKEM", "PQCkemKAT_19888.rsp", "FrodoKEM-640-AES",
                 "d1e69503e9042f9484b6e01a466865baa607471c63d7e45d2409f639ba161206"),
    "e976-shake": ("eFrodoKEM", "PQCkemKAT_31296_shake.rsp", "FrodoKEM-976-SHAKE",
                   "32b0ad60047273fb52696f0516acac7ed083e31f5478b416d579ae5e8d8e734c"),
    "e976-aes": ("eFrodoKEM", "PQCkemKAT_31296.rsp", "FrodoKEM-976-AES",
                 "32ed6b1622c845b487c3170ce6878df7baae07e90bd2819a19e5960ce04a55f7"),
    "e1344-shake": ("eFrodoKEM", "PQCkemKAT_43088_shake.rsp", "FrodoKEM-1344-SHAKE",
                    "591adc09a718afbc0ac36e1f57a191e557fe4eec7899e078104b9706b75e2f96"),
    "e1344-aes": ("eFrodoKEM", "PQCkemKAT_43088.rsp", "FrodoKEM-1344-AES",
                  "9756f7c8cc88d7048ff6e81fa66425bb1392e35c1d30016c190dba17de15221a"),
}


def algorithm(key):
    """The ontology identifier: frodokem-640-shake, efrodokem-640-shake, ..."""
    return ("efrodokem-" + key[1:]) if key.startswith("e") else ("frodokem-" + key)


def lengths(key):
    ephemeral = key.startswith("e")
    size = key.lstrip("e").split("-")[0]
    sk, pk, ct, ect, ss = SIZES[size]
    return {"seed": 48, "pk": pk, "sk": sk, "ct": ect if ephemeral else ct, "ss": ss}


def read(directory, folder, name, pinned):
    candidates = [folder + "_KAT_" + name]
    if folder == "FrodoKEM":
        candidates.append(name)
    for candidate in candidates:
        path = os.path.join(directory, candidate)
        if os.path.exists(path):
            with open(path, "rb") as f:
                raw = f.read()
            digest = hashlib.sha256(raw).hexdigest()
            if digest != pinned:
                raise SystemExit(f"{path}: SHA-256 {digest} is not the pinned file {pinned}")
            return raw.decode("ascii")
    raise SystemExit(f"{folder}/KAT/{name} not found in {directory} as any of {candidates}")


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


def reduce(directory, key):
    folder, name, title, pinned = VARIANTS[key]
    want = lengths(key)
    cases = parse(read(directory, folder, name, pinned), title)
    if [c["count"] for c in cases] != [str(i) for i in range(100)]:
        raise SystemExit("expected counts 0 to 99, in order")
    out = []
    for c in cases:
        if set(c) != {"count", *want}:
            raise SystemExit(f"case {c['count']}: fields {sorted(c)}")
        raw = {k: bytes.fromhex(c[k]) for k in want}
        for k, n in want.items():
            if len(raw[k]) != n:
                raise SystemExit(f"{key} case {c['count']}: {k} is {len(raw[k])} bytes, not {n}")
        out.append({
            "count": c["count"],
            "seed": raw["seed"].hex(),
            "pk_sha256": hashlib.sha256(raw["pk"]).hexdigest(),
            "sk_sha256": hashlib.sha256(raw["sk"]).hexdigest(),
            "ct_sha256": hashlib.sha256(raw["ct"]).hexdigest(),
            "ss": raw["ss"].hex(),
        })
    where = folder + "/KAT/" + name
    return {
        "algorithm": algorithm(key),
        "source": f"{SOURCE}{where} (SHA-256 {pinned}), every case, reduced by "
                  "scripts/gen_frodokem_vectors.py: the DRBG seed and shared secret in full, "
                  "SHA-256 of the public key, secret key and ciphertext.",
        "cases": out,
    }


def write(doc, f):
    json.dump(doc, f, indent=1)
    f.write("\n")


def main():
    if len(sys.argv) == 4 and sys.argv[2] == "all":
        for key in VARIANTS:
            doc = reduce(sys.argv[1], key)
            path = os.path.join(sys.argv[3], doc["algorithm"] + ".json")
            with open(path, "w", newline="\n") as f:
                write(doc, f)
            print(f"{path}: {len(doc['cases'])} cases", file=sys.stderr)
        return
    if len(sys.argv) != 3 or sys.argv[2] not in VARIANTS:
        raise SystemExit(__doc__)
    doc = reduce(sys.argv[1], sys.argv[2])
    write(doc, sys.stdout)
    print(f"{doc['algorithm']}: {len(doc['cases'])} cases", file=sys.stderr)


if __name__ == "__main__":
    main()

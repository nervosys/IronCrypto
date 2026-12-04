"""Transcribe the HPKE test vectors for DHKEM(P-256, HKDF-SHA256) with
HKDF-SHA256 in base mode into testvectors/hpke-p256.json.

    python -I scripts/gen_hpke_p256_vectors.py <dir> > testvectors/hpke-p256.json

<dir> holds two published files, each checked against the SHA-256 below:

- test-vectors.json, the CFRG's full HPKE vector set, from
  https://raw.githubusercontent.com/cfrg/draft-irtf-cfrg-hpke/master/test-vectors.json
  (the same file, by digest, that scripts/gen_hpke_p384_vectors.py pins;
  fetched again on 2026-12-03 and unchanged);
- rfc9180.txt, from https://www.rfc-editor.org/rfc/rfc9180.txt.

Every value written is copied from test-vectors.json; nothing here computes
one. The base-mode cases with kem_id 0x0010 and kdf_id 0x0001 are taken for
the three AEADs ic-hpke implements -- AES-128-GCM, AES-256-GCM and
ChaCha20-Poly1305 -- each whole: the setup, all 257 encryptions (sequence
numbers 0 to 256) and the three exports. The export-only AEAD (0xFFFF) and the
HKDF-SHA512 key schedule (kdf_id 0x0003) are left out, as ic-hpke implements
neither.

Before writing, the two publications are compared. RFC 9180 prints the
AES-128-GCM case as appendix A.3.1 and the ChaCha20-Poly1305 case as A.5.1:
every setup value, the six encryptions and three exports the RFC prints, are
parsed from the text -- found by heading, joined across line wraps -- and must
equal the JSON's. The AES-256-GCM case is in the JSON only, so the `source`
field of each case says which publications it comes from.
"""

import hashlib
import json
import os
import re
import sys

PINNED = {
    "test-vectors.json": "61fc662f01996cd06d713dacf5e133167bd309a1f329442d53f1e21a47b3ede6",
    "rfc9180.txt": "f45a8b7c30231b26d668b1e8168074e5ab514b174d656b67e859895117f1f8f6",
}
KEM, KDF, MODE_BASE = 0x0010, 0x0001, 0x00
AEADS = {0x0001: "AES-128-GCM", 0x0002: "AES-256-GCM", 0x0003: "ChaCha20-Poly1305"}
# RFC 9180 appendix sections that print a base-mode P-256/HKDF-SHA256 case.
RFC_SECTIONS = {0x0001: "A.3.1.", 0x0003: "A.5.1."}
SETUP_FIELDS = ["info", "ikmE", "ikmR", "skEm", "pkEm", "skRm", "pkRm", "enc",
                "shared_secret", "key_schedule_context", "secret", "key",
                "base_nonce", "exporter_secret"]
KEY = re.compile(r"^\s{3}([A-Za-z_][A-Za-z_ ]*):\s?(.*)$")
HEX = re.compile(r"^\s{3}([0-9a-f]+)$")


def load(directory, name):
    raw = open(os.path.join(directory, name), "rb").read()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != PINNED[name]:
        raise SystemExit(f"{name}: SHA-256 {digest} is not the pinned file")
    return raw


def rfc_pairs(lines, heading, next_heading):
    """`name: value` pairs from heading to next_heading, values joined across
    the RFC's line wraps; page headers and footers fall through."""
    a = next(i for i, l in enumerate(lines) if l.startswith(heading + "  "))
    b = next(i for i, l in enumerate(lines) if i > a and l.startswith(next_heading))
    out = []
    for line in lines[a + 1:b]:
        m = KEY.match(line)
        if m:
            out.append([m.group(1), m.group(2).strip()])
            continue
        m = HEX.match(line)
        if m and out:
            out[-1][1] += m.group(1)
    return out


def rfc_case(lines, section):
    """The setup, encryptions and exports RFC 9180 prints in `section`."""
    n = section.rstrip(".")
    setup = dict(rfc_pairs(lines, f"{n}.", f"{n}.1."))
    encryptions, exports = [], []
    for k, v in rfc_pairs(lines, f"{n}.1.", f"{n}.2."):
        if k == "sequence number":
            encryptions.append({"seq": int(v)})
        else:
            encryptions[-1][k] = v
    for k, v in rfc_pairs(lines, f"{n}.2.", "A."):
        if k == "exporter_context":
            exports.append({"exporter_context": v})
        else:
            exports[-1][k] = v
    return setup, encryptions, exports


def check_against_rfc(case, rfc):
    setup, encryptions, exports = rfc
    want_ids = {"mode": MODE_BASE, "kem_id": KEM, "kdf_id": KDF, "aead_id": case["aead_id"]}
    for k, v in want_ids.items():
        if int(setup[k]) != v:
            raise SystemExit(f"RFC {k} is {setup[k]}, expected {v}")
    for k in SETUP_FIELDS:
        if setup[k] != case[k]:
            raise SystemExit(f"aead {case['aead_id']}: RFC and JSON differ on {k}")
    if len(encryptions) != 6 or len(exports) != 3:
        raise SystemExit("the RFC section did not parse to six encryptions and three exports")
    for e in encryptions:
        j = case["encryptions"][e["seq"]]
        for k in ("pt", "aad", "nonce", "ct"):
            if e[k] != j[k]:
                raise SystemExit(f"aead {case['aead_id']} seq {e['seq']}: RFC and JSON differ on {k}")
    for e, j in zip(exports, case["exports"]):
        if (e["exporter_context"], int(e["L"]), e["exported_value"]) != \
                (j["exporter_context"], j["L"], j["exported_value"]):
            raise SystemExit(f"aead {case['aead_id']}: RFC and JSON differ on an export")
    return len(SETUP_FIELDS) + 4 * len(encryptions) + 3 * len(exports)


def seq_of(base_nonce, nonce):
    """The sequence number a nonce carries: base_nonce XOR nonce, which must
    leave nothing in the first four bytes."""
    x = bytes(a ^ b for a, b in zip(bytes.fromhex(base_nonce), bytes.fromhex(nonce)))
    if any(x[:4]):
        raise SystemExit("a nonce is not the base nonce XOR a 64-bit sequence number")
    return int.from_bytes(x, "big")


def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    cfrg = json.loads(load(sys.argv[1], "test-vectors.json"))
    lines = load(sys.argv[1], "rfc9180.txt").decode("utf-8-sig").split("\n")

    chosen = {t["aead_id"]: t for t in cfrg
              if t["mode"] == MODE_BASE and t["kem_id"] == KEM and t["kdf_id"] == KDF
              and t["aead_id"] in AEADS}
    if sorted(chosen) != sorted(AEADS):
        raise SystemExit(f"expected one case per AEAD, found {sorted(chosen)}")

    compared = 0
    cases = []
    for aead_id, name in AEADS.items():
        t = chosen[aead_id]
        if aead_id in RFC_SECTIONS:
            compared += check_against_rfc(t, rfc_case(lines, RFC_SECTIONS[aead_id]))
            source = f"RFC 9180 appendix {RFC_SECTIONS[aead_id].rstrip('.')} and CFRG test-vectors.json"
        else:
            source = "CFRG test-vectors.json"
        if t["enc"] != t["pkEm"]:
            raise SystemExit("enc is not pkEm")
        common = {"aead_id": f"{aead_id:04x}", "aead": name, "source": source}
        cases.append({
            **common, "kind": "setup", "info": t["info"],
            "ikm_e": t["ikmE"], "ikm_r": t["ikmR"],
            "sk_em": t["skEm"], "pk_em": t["pkEm"], "sk_rm": t["skRm"], "pk_rm": t["pkRm"],
            "enc": t["enc"], "shared_secret": t["shared_secret"],
            "key_schedule_context": t["key_schedule_context"], "secret": t["secret"],
            "key": t["key"], "base_nonce": t["base_nonce"],
            "exporter_secret": t["exporter_secret"],
        })
        if len(t["encryptions"]) != 257:
            raise SystemExit(f"aead {aead_id}: {len(t['encryptions'])} encryptions, not 257")
        for i, e in enumerate(t["encryptions"]):
            if seq_of(t["base_nonce"], e["nonce"]) != i:
                raise SystemExit(f"aead {aead_id}: encryption {i} is out of sequence")
            cases.append({**common, "kind": "encryption", "seq": str(i), "aad": e["aad"],
                          "pt": e["pt"], "nonce": e["nonce"], "ct": e["ct"]})
        for x in t["exports"]:
            cases.append({**common, "kind": "export", "exporter_context": x["exporter_context"],
                          "length": str(x["L"]), "value": x["exported_value"]})

    if compared != 2 * (len(SETUP_FIELDS) + 24 + 9):
        raise SystemExit(f"compared {compared} RFC values, expected {2 * (len(SETUP_FIELDS) + 33)}")
    json.dump({
        "algorithm": "hpke base mode, DHKEM(P-256, HKDF-SHA256), HKDF-SHA256",
        "source": "Transcribed by scripts/gen_hpke_p256_vectors.py from the CFRG HPKE "
                  "test-vectors.json (https://raw.githubusercontent.com/cfrg/draft-irtf-cfrg-hpke/"
                  "master/test-vectors.json, SHA-256 " + PINNED["test-vectors.json"] + "): the "
                  "base-mode cases for kem_id 0x0010, kdf_id 0x0001 and AEADs 0x0001, 0x0002 and "
                  "0x0003, every encryption and export. Before writing, the script compared the "
                  "AES-128-GCM and ChaCha20-Poly1305 cases with RFC 9180 appendices A.3.1 and "
                  "A.5.1 (rfc9180.txt, SHA-256 " + PINNED["rfc9180.txt"] + "), every value the RFC "
                  "prints. Published values; nothing here was computed.",
        "cases": cases,
    }, sys.stdout, indent=1)
    sys.stdout.write("\n")
    print(f"{len(cases)} cases; {compared} values compared with RFC 9180", file=sys.stderr)


if __name__ == "__main__":
    main()

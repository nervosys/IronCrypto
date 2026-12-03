"""Extract NIST ACVP's ML-DSA internal-interface cases into this repository's
vector format.

    python scripts/gen_mldsa_mu_vectors.py <sigGen internalProjection.json> \\
        <sigVer internalProjection.json> > testvectors/ml-dsa-mu.json

The inputs are usnistgov/ACVP-Server at commit
975de31eb83d87039ec88934fdc47d8c312b892d, the commit the other ML-DSA files
here came from:

    gen-val/json-files/ML-DSA-sigGen-FIPS204/internalProjection.json
        SHA-256 72dcaf5f69853ca267ccd16af9cb40949786aca0fcfbf05d1ebeba132b93af22
    gen-val/json-files/ML-DSA-sigVer-FIPS204/internalProjection.json
        SHA-256 47cdd6314c7f746d02421ffcba89d4dbc7bb875ac49e07a029fdfc26fba55437

and are checked against those hashes. The internal projection is used because
it carries the expected values beside the inputs.

Every test group whose `signatureInterface` is `internal` is taken, all of
its cases:

- `externalMu: true`: the case gives `mu`, the 64-byte message representative
  of FIPS 204 Algorithm 7 line 6 (and Algorithm 8 line 7), computed outside
  the signer. Kind `sign-mu` or `verify-mu`.
- `externalMu: false`: the case gives `message`, which for the internal
  interface is M' itself, the input to ML-DSA.Sign_internal. Kind
  `sign-internal` or `verify-internal`; the test computes
  mu = H(H(pk, 64) || M', 64) as Algorithm 7 does.

Signing groups are deterministic (no `rnd`; the test passes 32 zero bytes, as
FIPS 204 Algorithm 2 line 5 does for the deterministic variant) or hedged with
the case's `rnd`. Verification cases carry `testPassed`, written here as
`valid` = "01" or "00".

Nothing here computes a cryptographic value: every byte string is copied from
the input, and the script fails if a group has a shape it does not expect.
"""

import hashlib
import json
import sys

SIGGEN_SHA256 = "72dcaf5f69853ca267ccd16af9cb40949786aca0fcfbf05d1ebeba132b93af22"
SIGVER_SHA256 = "47cdd6314c7f746d02421ffcba89d4dbc7bb875ac49e07a029fdfc26fba55437"


def load(path, want):
    data = open(path, "rb").read()
    got = hashlib.sha256(data).hexdigest()
    if got != want:
        sys.exit("%s: SHA-256 %s, expected %s" % (path, got, want))
    return json.loads(data)


def main():
    siggen = load(sys.argv[1], SIGGEN_SHA256)
    sigver = load(sys.argv[2], SIGVER_SHA256)
    cases = []
    for doc, verb in ((siggen, "sign"), (sigver, "verify")):
        assert doc["algorithm"] == "ML-DSA", doc["algorithm"]
        for g in doc["testGroups"]:
            if g["signatureInterface"] != "internal":
                continue
            assert g["preHash"] == "none", g["tgId"]
            ext = g["externalMu"]
            assert isinstance(ext, bool), g["tgId"]
            kind = "%s-%s" % (verb, "mu" if ext else "internal")
            for t in g["tests"]:
                case = {
                    "parameter_set": g["parameterSet"],
                    "kind": kind,
                    "source": "ACVP %s tgId %d tcId %d"
                    % ("ML-DSA-sigGen-FIPS204" if verb == "sign" else "ML-DSA-sigVer-FIPS204",
                       g["tgId"], t["tcId"]),
                    "pk": t["pk"].lower(),
                }
                if ext:
                    assert len(t["mu"]) == 128, (g["tgId"], t["tcId"])
                    case["mu"] = t["mu"].lower()
                else:
                    case["message"] = t["message"].lower()
                if verb == "sign":
                    case["sk"] = t["sk"].lower()
                    if g["deterministic"]:
                        assert "rnd" not in t
                    else:
                        case["rnd"] = t["rnd"].lower()
                else:
                    case["valid"] = "01" if t["testPassed"] else "00"
                case["signature"] = t["signature"].lower()
                cases.append(case)
    # LF on every platform, as the repository stores it.
    sys.stdout.reconfigure(newline="\n")
    out = sys.stdout
    out.write("{\n")
    out.write(' "algorithm": "ml-dsa-internal",\n')
    out.write(
        ' "source": %s,\n'
        % json.dumps(
            "NIST ACVP ML-DSA-sigGen-FIPS204 and ML-DSA-sigVer-FIPS204 "
            "internalProjection.json, usnistgov/ACVP-Server "
            "975de31eb83d87039ec88934fdc47d8c312b892d, every internal-interface "
            "group, converted by scripts/gen_mldsa_mu_vectors.py"
        )
    )
    out.write(' "cases": [\n')
    out.write(",\n".join("  " + json.dumps(c, separators=(", ", ": ")) for c in cases))
    out.write("\n ]\n}\n")
    print(len(cases), "cases", file=sys.stderr)


if __name__ == "__main__":
    main()

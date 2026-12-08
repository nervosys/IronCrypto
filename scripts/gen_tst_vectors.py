"""Generate testvectors/rfc3161-tst.json: RFC 3161 time-stamp tokens that
OpenSSL made, for `ic_sig::tsp`.

    python scripts/gen_tst_vectors.py > testvectors/rfc3161-tst.json

RFC 3161 and RFC 5816 publish no complete token, so these come from an
independent implementation: the `openssl` command, 3.5 or later. The script
builds a throwaway CA and time-stamping authorities, asks each for a token
with `openssl ts -query` and `openssl ts -reply`, and records OpenSSL's own
reading of every token (`openssl ts -reply -token_in -text`) beside it: the
version, policy, imprint and its hash, serial number, genTime, accuracy,
ordering, nonce and whether a TSA name is present. The Rust tests require
their parse to agree with that reading field for field.

`openssl ts` signs through PKCS#7, which has no RSASSA-PSS and no Ed25519.
Those two tokens are made by `openssl cms -sign -cades` over a TSTInfo that
`openssl ts -reply` wrote, with `-econtent_type` id-ct-TSTInfo, which gives
the same structure with a signingCertificateV2 attribute.

Every token is checked before it is written: `openssl ts -verify` for those
`openssl ts` made, `openssl cms -verify` for the other two, and the imprint
recomputed here with hashlib. A token that does not verify stops the script.

Three more things are recorded:

- certificates for the extended-key-usage helper: one with id-kp-timeStamping
  alone and critical, as RFC 3161 section 2.3 requires, and four that break
  that rule in different ways;
- one token whose certificate identifier is RFC 2634's ESSCertID, which hashes
  the certificate with SHA-1, and no ESSCertIDv2, which this library cannot
  check and must refuse as unsupported;
- a C2PA v2 time-stamp (C2PA 2.2 section 10.3.2.5): a COSE_Sign1 from
  testvectors/cose-sign1.json with a token over its countersignature
  ToBeSigned, which this script computes itself from C2PA 2.2 sections
  10.3.2.5.2, 10.3.2.5.3 and 13.2.3, placed in a `sigTst2` header. The ES256
  message's unprotected header is replaced, which the signature does not
  cover.

One TSA is Ed25519 from a fixed seed, `ED25519_SEED` below, so that the Rust
tests can re-sign altered tokens with the same key and certificate: a missing
or wrong attribute must be refused for itself, not only because the
signature broke. **These are test keys in a public repository and protect
nothing.** Every other key is generated and discarded, so no two runs give
the same file.

Interoperability vectors from an independent implementation, not values from
a standard.
"""

import hashlib
import json
import os
import subprocess
import sys
import tempfile

POLICY = "1.2.3.4.5.6"
ESS_V1_POLICY = "1.2.3.4.5.7"
ED25519_SEED = bytes(range(0x40, 0x60))
OID_TSTINFO = "1.2.840.113549.1.9.16.1.4"
MONTHS = {m: i + 1 for i, m in enumerate(
    "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split())}

EXT_TSA = ("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
           "extendedKeyUsage=critical,timeStamping\n")
EXT_CA = "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n"
P256 = ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"]
EKU_CERTS = [
    ("time-stamping-critical", "extendedKeyUsage=critical,timeStamping\n", True),
    ("no-eku", "keyUsage=critical,digitalSignature\n", False),
    ("time-stamping-not-critical", "extendedKeyUsage=timeStamping\n", False),
    ("time-stamping-and-server-auth", "extendedKeyUsage=critical,timeStamping,serverAuth\n",
     False),
    ("server-auth-only", "extendedKeyUsage=critical,serverAuth\n", False),
]

# (name, key arguments, signer digest, imprint hash, ESSCertIDv2 hash or
#  "sha1" for ESSCertID, certReq, nonce, extra ts config, how it is signed)
TOKENS = [
    ("es256", ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"], "sha256",
     "sha256", "sha256", True, True,
     "accuracy = secs:1, millisecs:500, microsecs:100\nordering = yes\ntsa_name = yes\n"
     "clock_precision_digits = 3\n", "ts"),
    ("es384", ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"], "sha384",
     "sha384", "sha384", True, True, "accuracy = secs:2\n", "ts"),
    ("es512", ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-521"], "sha512",
     "sha512", "sha512", True, False, "accuracy = millisecs:20\nclock_precision_digits = 6\n",
     "ts"),
    ("rsa-pkcs1-sha256-no-cert", ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"],
     "sha256", "sha512", "sha256", False, False, "", "ts"),
    ("rsa-pkcs1-sha384", ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072"],
     "sha384", "sha256", "sha256", True, True, "ordering = yes\n", "ts"),
    ("rsa-pss-sha256", ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"],
     "sha256", "sha256", "sha256", True, True, "", "cms-pss"),
    ("ed25519", None, "sha512", "sha256", "sha512", True, True, "", "cms"),
    ("ess-cert-id-v1-only", ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"],
     "sha256", "sha256", "sha1", True, True, "", "ts"),
]


def run(*args, cwd, stdin=None):
    r = subprocess.run(args, cwd=cwd, capture_output=True, input=stdin,
                       env=dict(os.environ, OPENSSL_CONF=os.path.join(cwd, "empty.cnf")))
    if r.returncode:
        sys.stderr.write(r.stderr.decode())
        raise SystemExit(f"failed: {' '.join(args)}")
    return r.stdout


def read(cwd, name):
    with open(os.path.join(cwd, name), "rb") as f:
        return f.read()


def write(cwd, name, data):
    with open(os.path.join(cwd, name), "wb") as f:
        f.write(data.encode() if isinstance(data, str) else data)


def der_of_pem(cwd, pem):
    return run("openssl", "x509", "-in", pem, "-outform", "DER", cwd=cwd)


def issue(cwd, name, keyargs, ext, subject):
    """A key and a certificate for it, signed by the CA."""
    if keyargs is None:
        # Ed25519 from the fixed seed: PKCS#8 is the RFC 8410 prefix and the seed.
        write(cwd, name + ".key.der", bytes.fromhex("302e020100300506032b657004220420")
              + ED25519_SEED)
        run("openssl", "pkey", "-inform", "DER", "-in", name + ".key.der",
            "-out", name + ".key", cwd=cwd)
    else:
        run("openssl", "genpkey", *keyargs, "-out", name + ".key", cwd=cwd)
    write(cwd, name + ".ext", ext)
    run("openssl", "req", "-new", "-key", name + ".key", "-subj", subject,
        "-out", name + ".csr", cwd=cwd)
    run("openssl", "x509", "-req", "-in", name + ".csr", "-CA", "ca.pem", "-CAkey", "ca.key",
        "-days", "3650", "-extfile", name + ".ext", "-out", name + ".pem", cwd=cwd)
    return der_of_pem(cwd, name + ".pem")


def oid_der(dotted):
    """An object identifier's DER content, from X.690 section 8.19."""
    arcs = [int(a) for a in dotted.split(".")]
    out = b""
    for v in [arcs[0] * 40 + arcs[1]] + arcs[2:]:
        chunk = [v & 0x7f]
        v >>= 7
        while v:
            chunk.append(0x80 | (v & 0x7f))
            v >>= 7
        out += bytes(reversed(chunk))
    return out


def flat(view):
    """OpenSSL's reading as flat string fields, for ic-vectors: absent is ""."""
    acc = view["accuracy"] or {}
    num = lambda v: "" if v is None else str(v)
    return {
        "version": str(view["version"]),
        "policy": view["policy"],
        "policy_der": oid_der(view["policy"]).hex(),
        "imprint_hash": view["imprint_hash"],
        "imprint": view["imprint"],
        "serial": view["serial"],
        "gen_time": view["gen_time"],
        "accuracy": "true" if view["accuracy"] else "false",
        "accuracy_seconds": num(acc.get("seconds")),
        "accuracy_millis": num(acc.get("millis")),
        "accuracy_micros": num(acc.get("micros")),
        "ordering": "true" if view["ordering"] else "false",
        "nonce": view["nonce"] or "",
        "tsa_name": "true" if view["tsa_name"] else "false",
    }


def openssl_view(cwd, token):
    """OpenSSL's reading of a token's TSTInfo, as `ts -reply -text` prints it."""
    text = run("openssl", "ts", "-reply", "-in", token, "-token_in", "-text",
               cwd=cwd).decode()
    lines = text.replace("\r", "").split("\n")
    view = {"accuracy": None, "nonce": None, "tsa_name": False, "ordering": False}
    imprint = ""
    i = 0
    while i < len(lines):
        line = lines[i]
        key, _, value = line.partition(": ")
        if key == "Version":
            view["version"] = int(value)
        elif key == "Policy OID":
            view["policy"] = value
        elif key == "Hash Algorithm":
            view["imprint_hash"] = value
        elif line == "Message data:":
            while i + 1 < len(lines) and lines[i + 1].startswith("    "):
                i += 1
                imprint += lines[i][11:59].replace("-", " ").replace(" ", "")
        elif key == "Serial number":
            view["serial"] = value[2:].lower()
        elif key == "Time stamp":
            # "Dec  8 15:41:50.011 2026 GMT" to "20261208154150.011Z".
            mon, day, clock, year, gmt = value.split()
            assert gmt == "GMT", value
            hms, _, frac = clock.partition(".")
            view["gen_time"] = (f"{int(year):04}{MONTHS[mon]:02}{int(day):02}"
                                + hms.replace(":", "") + ("." + frac if frac else "") + "Z")
        elif key == "Accuracy" and value != "unspecified":
            acc = {"seconds": None, "millis": None, "micros": None}
            for part in value.split(", "):
                n, unit = part.split()
                acc[unit] = None if n == "unspecified" else int(n, 16)
            view["accuracy"] = acc
        elif key == "Ordering":
            view["ordering"] = value == "yes"
        elif key == "Nonce" and value != "unspecified":
            view["nonce"] = value[2:].lower()
        elif key == "TSA" and value != "unspecified":
            view["tsa_name"] = True
        i += 1
    view["imprint"] = imprint.lower()
    return view


def ts_config(digest, ess, extra):
    # sha1 gives RFC 2634's ESSCertID; anything else RFC 5035's ESSCertIDv2.
    return ("[ tsa ]\ndefault_tsa = tsa_config\n[ tsa_config ]\nserial = serial\n"
            f"crypto_device = builtin\nsigner_digest = {digest}\n"
            f"default_policy = {ESS_V1_POLICY if ess == 'sha1' else POLICY}\n"
            "digests = sha256, sha384, sha512\n"
            f"ess_cert_id_chain = no\ness_cert_id_alg = {ess}\n" + extra)


def ts_token(cwd, name, digest, imprint_hash, ess, cert_req, nonce, extra, data):
    """A token from `openssl ts -reply`, checked by `openssl ts -verify`."""
    write(cwd, name + ".data", data)
    write(cwd, name + ".cnf", ts_config(digest, ess, extra))
    query = ["openssl", "ts", "-query", "-data", name + ".data", "-" + imprint_hash,
             "-out", name + ".tsq"]
    query += ["-cert"] if cert_req else []
    query += [] if nonce else ["-no_nonce"]
    run(*query, cwd=cwd)
    run("openssl", "ts", "-reply", "-queryfile", name + ".tsq", "-signer", name + ".pem",
        "-inkey", name + ".key", "-config", name + ".cnf", "-out", name + ".tsr", cwd=cwd)
    status = run("openssl", "ts", "-reply", "-in", name + ".tsr", "-text", cwd=cwd).decode()
    assert "Status: Granted." in status, status
    run("openssl", "ts", "-reply", "-in", name + ".tsr", "-token_out", "-out",
        name + ".tok", cwd=cwd)
    verify = ["openssl", "ts", "-verify", "-data", name + ".data", "-in", name + ".tok",
              "-token_in", "-CAfile", "ca.pem"]
    verify += [] if cert_req else ["-untrusted", name + ".pem"]
    out = run(*verify, cwd=cwd).decode()
    assert "Verification: OK" in out, out
    return read(cwd, name + ".tok")


def cms_token(cwd, name, digest, imprint_hash, pss, data):
    """A token from `openssl cms -sign -cades` over a TSTInfo `openssl ts` wrote."""
    # The TSTInfo comes from a token an ordinary P-256 TSA made for this data.
    issue(cwd, name + "-src", P256, EXT_TSA, "/CN=IronCrypto TSA " + name + "-src")
    ts_token(cwd, name + "-src", "sha256", imprint_hash, "sha256", True, True, "", data)
    tok = name + "-src.tok"
    # eContent: the TSTInfo inside [0] EXPLICIT OCTET STRING.
    parsed = run("openssl", "asn1parse", "-inform", "DER", "-in", tok, cwd=cwd).decode()
    offset = None
    for line in parsed.splitlines():
        if "OBJECT" in line and "id-smime-ct-TSTInfo" in line or OID_TSTINFO in line:
            offset = "found"
        elif offset == "found" and "OCTET STRING" in line:
            offset = int(line.split(":")[0])
            break
    run("openssl", "asn1parse", "-inform", "DER", "-in", tok, "-strparse", str(offset),
        "-noout", "-out", name + ".tstinfo", cwd=cwd)
    sign = ["openssl", "cms", "-sign", "-binary", "-nodetach", "-cades", "-nosmimecap",
            "-econtent_type", OID_TSTINFO, "-md", digest, "-signer", name + ".pem",
            "-inkey", name + ".key", "-in", name + ".tstinfo", "-outform", "DER",
            "-out", name + ".tok"]
    if pss:
        sign += ["-keyopt", "rsa_padding_mode:pss", "-keyopt", "rsa_pss_saltlen:digest"]
    run(*sign, cwd=cwd)
    content = run("openssl", "cms", "-verify", "-binary", "-inform", "DER", "-in",
                  name + ".tok", "-CAfile", "ca.pem", "-purpose", "timestampsign",
                  cwd=cwd)
    assert content == read(cwd, name + ".tstinfo")
    return read(cwd, name + ".tok")


# ---------------------------------------------------------------------------
# Minimal CBOR, written here from RFC 8949, for the C2PA case.
# ---------------------------------------------------------------------------

def cbor_head(major, n):
    if n < 24:
        return bytes([major << 5 | n])
    for ai, width in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < 1 << (8 * width):
            return bytes([major << 5 | ai]) + n.to_bytes(width, "big")
    raise ValueError(n)


def cbor_bstr(b):
    return cbor_head(2, len(b)) + b


def cbor_tstr(s):
    return cbor_head(3, len(s.encode())) + s.encode()


def cbor_item_end(buf, i):
    """The offset just past the well-formed, definite-length item at `i`."""
    major, ai = buf[i] >> 5, buf[i] & 31
    i += 1
    if ai < 24:
        n = ai
    else:
        width = {24: 1, 25: 2, 26: 4, 27: 8}[ai]
        n = int.from_bytes(buf[i:i + width], "big")
        i += width
    if major in (0, 1, 7):
        return i
    if major in (2, 3):
        return i + n
    if major == 6:
        return cbor_item_end(buf, i)
    for _ in range(n * (2 if major == 5 else 1)):
        i = cbor_item_end(buf, i)
    return i


def c2pa_case(cwd, root):
    """A sigTst2 token over a COSE_Sign1 from testvectors/cose-sign1.json."""
    with open(os.path.join(root, "testvectors", "cose-sign1.json")) as f:
        cose_case = next(c for c in json.load(f)["cases"] if c["alg"] == "ES256")
    message = bytes.fromhex(cose_case["cose"])
    assert message[:2] == b"\xd2\x84", "a tagged COSE_Sign1"
    items, i = [], 2
    for _ in range(4):
        end = cbor_item_end(message, i)
        items.append(message[i:end])
        i = end
    assert i == len(message)
    protected_item, _, payload_item, signature_item = items
    # The protected header's bytes, without their bstr head.
    assert protected_item[0] >> 5 == 2
    ai = protected_item[0] & 31
    protected = protected_item[1 + {24: 1, 25: 2, 26: 4, 27: 8}.get(ai, 0):]
    # C2PA 2.2 section 10.3.2.5.3: a Sig_structure with context
    # "CounterSignature"; section 13.2.3: body_protected is the protected
    # bucket, sign_protected is omitted for COSE_Sign1, external_aad is empty;
    # section 10.3.2.5.2: the v2 payload is the signature field "including
    # the bytes that indicate the major type and the length".
    to_be_signed = (cbor_head(4, 4) + cbor_tstr("CounterSignature") + cbor_bstr(protected)
                    + cbor_bstr(b"") + cbor_bstr(signature_item))
    issue(cwd, "c2pa", P256, EXT_TSA, "/CN=IronCrypto TSA c2pa")
    token = ts_token(cwd, "c2pa", "sha256", "sha256", "sha256", True, True, "",
                     to_be_signed)
    tsa_der = der_of_pem(cwd, "c2pa.pem")
    # unprotected = {"sigTst2": {"tstTokens": [{"val": token}]}}
    unprotected = (cbor_head(5, 1) + cbor_tstr("sigTst2") + cbor_head(5, 1)
                   + cbor_tstr("tstTokens") + cbor_head(4, 1) + cbor_head(5, 1)
                   + cbor_tstr("val") + cbor_bstr(token))
    with_tst = b"\xd2\x84" + protected_item + unprotected + payload_item + signature_item
    return {
        "kind": "c2pa",
        "name": "c2pa-sigtst2-es256",
        "cose": with_tst.hex(),
        "cose_spki": cose_case["spki"],
        "cose_payload": cose_case["payload"],
        "cose_detached": "true" if cose_case["detached"] == "01" else "false",
        "cose_external_aad": cose_case["external_aad"],
        "to_be_signed": to_be_signed.hex(),
        "token": token.hex(),
        "tsa_cert": tsa_der.hex(),
        **flat(openssl_view(cwd, "c2pa.tok")),
    }


def main():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    version = None
    cases = []
    with tempfile.TemporaryDirectory() as cwd:
        write(cwd, "empty.cnf", "")
        version = run("openssl", "version", cwd=cwd).decode().strip()
        write(cwd, "serial", "01\n")
        run("openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384",
            "-out", "ca.key", cwd=cwd)
        run("openssl", "req", "-x509", "-new", "-key", "ca.key", "-subj",
            "/CN=IronCrypto RFC 3161 test CA", "-days", "3650",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign", "-out", "ca.pem", cwd=cwd)
        ca_der = der_of_pem(cwd, "ca.pem")

        for (name, keyargs, digest, imprint_hash, ess, cert_req, nonce, extra,
             how) in TOKENS:
            tsa_der = issue(cwd, name, keyargs, EXT_TSA, "/CN=IronCrypto TSA " + name)
            data = f"IronCrypto RFC 3161 vector: {name}".encode()
            if how == "ts":
                token = ts_token(cwd, name, digest, imprint_hash, ess, cert_req, nonce,
                                 extra, data)
            else:
                token = cms_token(cwd, name, digest, imprint_hash, how == "cms-pss", data)
            view = openssl_view(cwd, name + ".tok")
            assert view["imprint"] == hashlib.new(imprint_hash, data).hexdigest(), name
            cases.append({
                "kind": "token",
                "name": name,
                "signer_digest": digest,
                "ess_cert_id": "ESSCertID (SHA-1)" if ess == "sha1" else
                               f"ESSCertIDv2 ({ess})",
                "made_by": "openssl ts -reply" if how == "ts" else "openssl cms -sign -cades",
                "data": data.hex(),
                "token": token.hex(),
                "tsa_cert": tsa_der.hex(),
                "cert_included": "true" if cert_req else "false",
                "expect": "unsupported" if ess == "sha1" else "verifies",
                "tsa_seed": ED25519_SEED.hex() if keyargs is None else "",
                **flat(view),
            })

        for name, ext, ok in EKU_CERTS:
            der = issue(cwd, "eku-" + name, ["-algorithm", "EC", "-pkeyopt",
                                             "ec_paramgen_curve:P-256"], ext,
                        "/CN=IronCrypto EKU " + name)
            cases.append({"kind": "eku", "name": name, "cert": der.hex(),
                          "time_stamping_only": "true" if ok else "false"})

        cases.append(c2pa_case(cwd, root))

    json.dump({
        "algorithm": "RFC 3161 TimeStampToken (CMS SignedData over TSTInfo), RFC 5816 "
                     "ESSCertIDv2",
        "source": f"scripts/gen_tst_vectors.py with {version}: tokens from `openssl ts "
                  "-reply`, and for RSASSA-PSS and Ed25519 from `openssl cms -sign -cades` "
                  "over an `openssl ts` TSTInfo, each verified by OpenSSL before it was "
                  "written; the fields from `version` to `tsa_name` are OpenSSL's reading of "
                  "the TSTInfo (`openssl ts -reply -token_in -text`). Throwaway CA and "
                  "TSAs: test keys that protect nothing; the Ed25519 TSA's seed is "
                  f"{ED25519_SEED.hex()}. Interoperability vectors from an independent "
                  "implementation, not values from a standard.",
        "ca": ca_der.hex(),
        "cases": cases,
    }, sys.stdout, indent=1)
    print()


if __name__ == "__main__":
    main()

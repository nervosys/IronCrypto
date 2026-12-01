"""Build the AES-CCM, AES-SIV, AES-OCB3 and AES-XTS vector files in testvectors/.

    python scripts/gen_aead_modes_vectors.py <dir> testvectors

<dir> holds the source documents, downloaded unchanged:

    rfc3610.txt, rfc5297.txt, rfc7253.txt   https://www.rfc-editor.org/rfc/rfcNNNN.txt
    sp800-38c.txt                           text of https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38c.pdf
    testmgr.h                               https://raw.githubusercontent.com/torvalds/linux/master/crypto/testmgr.h
    botan_xts.vec                           https://raw.githubusercontent.com/randombit/botan/master/src/tests/data/modes/xts.vec
    nist-cavp-xts/XTSGenAES128.rsp, XTSGenAES256.rsp
                                            from https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/aes/XTSTestVectors.zip
                                            ("format tweak value input - 128 hex str"); copies are in
                                            testvectors/sources/nist-cavp-xts/
    aes_ccm_test.json, aes_siv_cmac_test.json, aes_xts_test.json
                                            https://github.com/C2SP/wycheproof/tree/main/testvectors_v1

Nothing here computes a cryptographic value: every byte string is copied out of
one of those files, and each case says which.  The hex is read out of the text
of the RFCs and of the SP 800-38C PDF, so a transcription error would surface as
a failing vector rather than a quietly wrong one.
"""

import json
import os
import re
import sys


def read(d, name):
    with open(os.path.join(d, name), encoding="utf8") as f:
        text = f.read()
    # Line ends and trailing blanks differ between the sources.
    return "\n".join(line.rstrip() for line in text.replace("\r", "").split("\n"))


def hx(s):
    return re.sub(r"[^0-9a-fA-F]", "", s).lower()


def dump(out, name, algorithm, source, cases):
    with open(os.path.join(out, name), "w", encoding="utf8", newline="\n") as f:
        f.write("{\n")
        f.write(' "algorithm": %s,\n' % json.dumps(algorithm))
        f.write(' "source": %s,\n' % json.dumps(source))
        f.write(' "cases": [\n')
        f.write(",\n".join("  " + json.dumps(c, separators=(", ", ": ")) for c in cases))
        f.write("\n ]\n}\n")
    print(name, len(cases))


# --- AES-CCM ----------------------------------------------------------------

def rfc3610(text):
    cases = []
    for m in re.finditer(
        r"Packet Vector #(\d+) =+\n(.*?)(?=\n\s*=+ Packet Vector|\n\d+\.\s+Security|\Z)",
        text,
        re.S,
    ):
        n, body = int(m.group(1)), m.group(2)
        key = hx(re.search(r"AES Key =(.*)", body).group(1))
        nonce = hx(re.search(r"Nonce =(.*)", body).group(1))
        hdr = int(re.search(r"with (\d+) cleartext header octets", body).group(1))
        mac = hx(re.search(r"CBC-MAC  :(.*)", body).group(1))
        inp = re.search(
            r"\[Input with \d+ cleartext header octets\]\n(.*?)\n\s*CBC IV in", body, re.S
        )
        out = re.search(
            r"\[Authenticated and Encrypted Output\]\n(.*?)(?:\n\s*\n|\Z)", body, re.S
        )
        inp, out = hx(inp.group(1)), hx(out.group(1))
        t = len(mac) // 2
        aad = inp[: hdr * 2]
        assert out[: hdr * 2] == aad
        pt = inp[hdr * 2 :]
        ct_tag = out[hdr * 2 :]
        assert len(ct_tag) == len(pt) + 2 * t, n
        cases.append(
            {
                "key": key,
                "nonce": nonce,
                "aad": aad,
                "pt": pt,
                "ct": ct_tag[: len(pt)],
                "tag": ct_tag[len(pt) :],
                "source": "RFC 3610 section 8, packet vector #%d" % n,
                "result": "valid",
            }
        )
    assert len(cases) == 24, len(cases)
    return cases


def sp80038c(text):
    # Examples 1 to 3 as printed; example 4's 65536-byte AAD is built by the
    # test from the sixteen blocks the document gives, not stored here.
    cases = []
    start = text.index("C.1 Example 1\n")
    end = text.index("C.4 Example 4\n")
    chunk = text[start:end]
    # Page numbers (one to three digits; a hex line is eight) sit on lines of
    # their own between the fields.
    chunk = re.sub(r"\n\d{1,3} *\n", "\n", chunk)
    for i, part in enumerate(re.split(r"C\.\d Example \d", chunk)[1:], 1):

        def field(name, stop):
            m = re.search(r"\n" + name + r":(.*?)(?=\n" + stop + r")", part, re.S)
            return hx(m.group(1))

        k = field("K", "N:")
        n = field("N", "A:")
        a = field("A", "P:")
        p = field("P", "B:")
        t = field("T", "Ctr0:")
        c = hx(re.search(r"\nC:(.*)\Z", part, re.S).group(1))
        # The documents C is the ciphertext followed by the tag.
        # T above is the raw CBC-MAC; the tag is its XOR with S0, the end of C.
        assert len(c) == len(p) + len(t), (i, len(c), len(p))
        t = c[len(p) :]
        c = c[: len(p)]
        cases.append(
            {
                "key": k,
                "nonce": n,
                "aad": a,
                "pt": p,
                "ct": c,
                "tag": t,
                "source": "NIST SP 800-38C appendix C.%d" % i,
                "result": "valid",
            }
        )
    assert len(cases) == 3
    return cases


def wycheproof_ccm(d):
    cases = []
    for g in d["testGroups"]:
        for t in g["tests"]:
            cases.append(
                {
                    "key": t["key"],
                    "nonce": t["iv"],
                    "aad": t["aad"],
                    "pt": t["msg"],
                    "ct": t["ct"],
                    "tag": t["tag"],
                    "source": "Wycheproof aes_ccm_test.json tcId %d" % t["tcId"],
                    "result": t["result"],
                }
            )
    return cases


# --- AES-SIV ----------------------------------------------------------------

def rfc5297_a1(text):
    a1 = text[text.rindex("A.1.  Deterministic") : text.rindex("A.2.  Nonce-Based")]

    def block(after, before):
        m = re.search(after + r"\s*(.*?)\s*" + before, a1, re.S)
        return hx(m.group(1))

    def last_block(after):
        m = re.search(after + r"\s*((?:\s+[0-9a-f]{2,8}(?: [0-9a-f]{2,8})*)+)", a1)
        return hx(m.group(1))

    return {
        "key": block("Key:", "AD:"),
        "ad": block("AD:", "Plaintext:"),
        "pt": block("Plaintext:", "S2V-CMAC-AES"),
        "ct": last_block(r"IV \|\| C:"),
        "source": "RFC 5297 appendix A.1",
        "result": "valid",
    }


def wycheproof_siv(d):
    cases = []
    for g in d["testGroups"]:
        for t in g["tests"]:
            cases.append(
                {
                    "key": t["key"],
                    "ad": t["aad"],
                    "pt": t["msg"],
                    "ct": t["ct"],
                    "source": "Wycheproof aes_siv_cmac_test.json tcId %d" % t["tcId"],
                    "result": t["result"],
                }
            )
    return cases


# --- AES-OCB3 ---------------------------------------------------------------

def rfc7253(text):
    a = text[text.index("Appendix A.  Sample Results\n") :]
    # Page headers and footers sit between lines of some values.
    a = re.sub(r"\n\s*Krovetz & Rogaway.*\n", "\n", a)
    a = re.sub(r"\nRFC 7253 .*\n", "\n", a)
    cases = []
    key = "000102030405060708090a0b0c0d0e0f"
    first = a[: a.index("Next are several internal values")]
    for m in re.finditer(
        r"\n     N: ([0-9A-F]+)\n     A:(.*?)\n     P:(.*?)\n     C:(.*?)(?=\n\s*\n)",
        first,
        re.S,
    ):
        n, aa, p, c = (hx(x) for x in m.groups())
        # The last sixteen bytes of C are the tag.
        cases.append(
            {
                "key": key,
                "nonce": n,
                "aad": aa,
                "pt": p,
                "ct": c[: len(p)],
                "tag": c[len(p) :],
                "source": "RFC 7253 appendix A, N=%s" % n.upper(),
                "result": "valid",
            }
        )
    assert len(cases) == 16, len(cases)
    # The 96-bit-tag tuple under the reversed key.
    m = re.search(
        r"K: 0F0E0D0C0B0A09080706050403020100\n\n     N: ([0-9A-F]+)\n     A:(.*?)\n     P:(.*?)\n     C:(.*?)(?=\n\s*\n)",
        a,
        re.S,
    )
    n, aa, p, c = (hx(x) for x in m.groups())
    cases.append(
        {
            "key": "0f0e0d0c0b0a09080706050403020100",
            "nonce": n,
            "aad": aa,
            "pt": p,
            "ct": c[: len(p)],
            "tag": c[len(p) :],
            "source": "RFC 7253 appendix A, the 96-bit-tag tuple",
            "result": "valid",
        }
    )
    return cases


# --- AES-XTS ----------------------------------------------------------------

def linux_xts(text):
    start = text.index("aes_xts_tv_template[] = {")
    body = text[start : text.index("\n};", start)]
    cases = []
    for m in re.finditer(r"/\* (XTS-AES [^*]*?) \*/(.*?)(?=\}, \{|\Z)", body, re.S):
        label, blk = m.group(1).strip(), m.group(2)

        def cstr(field):
            mm = re.search(
                r"\." + field + r"\s*=\s*((?:\"(?:\\x[0-9a-f]{2})*\"\s*)+)", blk
            )
            return "".join(re.findall(r"\\x([0-9a-f]{2})", mm.group(1)))

        cases.append(
            {
                "key": cstr("key"),
                "tweak": cstr("iv"),
                "pt": cstr("ptext"),
                "ct": cstr("ctext"),
                "source": "IEEE 1619 annex B, as %s in Linux crypto/testmgr.h" % label,
                "result": "valid",
            }
        )
    return cases


def botan_xts(text):
    # Botan's file repeats IEEE vectors 1 to 4, 9, 15 and 19 under labels that do
    # not always agree with the standard's numbering; keep only what Linux does
    # not have (the ciphertext-stealing vectors, which are not a multiple of 16
    # bytes long). Botan's copies of the NIST CAVP cases are dropped: the .rsp
    # files themselves are read by cavp_xts.
    # Everything after this marker is Botan's own, and says so.
    text = text[: text.index("# SOURCE UNKNOWN")]
    cases = []
    label = ""
    sect = "ieee"
    for blk in re.split(r"\n\s*\n", text):
        lines = [l.strip() for l in blk.splitlines() if l.strip()]
        for l in lines:
            if l.startswith("# IEEE"):
                label = l[2:]
                sect = "ieee"
            elif l.startswith("# From NIST"):
                label = "NIST CAVP XTSGenAES"
                sect = "nist"
            elif l.startswith("# SOURCE UNKNOWN"):
                sect = "unknown"
        f = {}
        for l in lines:
            if "=" in l and not l.startswith("#"):
                k, v = l.split("=", 1)
                f[k.strip()] = v.strip()
        if {"Key", "Nonce", "In", "Out"} <= f.keys() and sect != "unknown":
            n = len(f["In"]) // 2
            if sect != "nist" and n % 16 != 0:
                cases.append(
                    {
                        "key": f["Key"].lower(),
                        "tweak": f["Nonce"].lower(),
                        "pt": f["In"].lower(),
                        "ct": f["Out"].lower(),
                        "source": "%s, as transcribed in Botan src/tests/data/modes/xts.vec"
                        % label,
                        "result": "valid",
                    }
                )
    return cases


def cavp_xts(d):
    """Every record of NIST's XTSGenAES128.rsp and XTSGenAES256.rsp (the
    128-bit hex tweak format), ENCRYPT and DECRYPT.  `bits` is DataUnitLen, in
    bits; the test skips those that are not whole bytes and counts them."""
    cases = []
    for name in ("XTSGenAES128.rsp", "XTSGenAES256.rsp"):
        direction = None
        f = {}
        def flush():
            if "Key" in f:
                cases.append(
                    {
                        "key": f["Key"].lower(),
                        "tweak": f["i"].lower(),
                        "pt": f["PT"].lower(),
                        "ct": f["CT"].lower(),
                        "direction": direction.lower(),
                        "bits": f["DataUnitLen"],
                        "source": "NIST CAVP %s [%s] COUNT = %s" % (name, direction, f["COUNT"]),
                        "result": "valid",
                    }
                )
        for line in read(os.path.join(d, "nist-cavp-xts"), name).split(chr(10)):
            line = line.strip()
            if line.startswith("[") and line.endswith("]"):
                flush()
                f = {}
                direction = line[1:-1]
            elif "=" in line and not line.startswith("#"):
                k, v = [x.strip() for x in line.split("=", 1)]
                if k == "COUNT":
                    flush()
                    f = {}
                f[k] = v
        flush()
    return cases


def wycheproof_xts(d):
    cases = []
    for g in d["testGroups"]:
        for t in g["tests"]:
            cases.append(
                {
                    "key": t["key"],
                    "tweak": t["iv"] + "00" * (16 - len(t["iv"]) // 2),
                    "pt": t["msg"],
                    "ct": t["ct"],
                    "source": "Wycheproof aes_xts_test.json tcId %d" % t["tcId"],
                    "result": t["result"],
                }
            )
    return cases


def main(d, out):
    ccm = (
        rfc3610(read(d, "rfc3610.txt"))
        + sp80038c(read(d, "sp800-38c.txt"))
        + wycheproof_ccm(json.loads(read(d, "aes_ccm_test.json")))
    )
    dump(
        out,
        "aes-ccm.json",
        "AES-CCM",
        "RFC 3610 section 8 (24 packet vectors), NIST SP 800-38C appendix C.1 to C.3, and Project Wycheproof testvectors_v1/aes_ccm_test.json, converted by scripts/gen_aead_modes_vectors.py. `result` is Wycheproof's for its cases and valid for the others. SP 800-38C C.4 (a 65536-byte AAD) is built in crates/ic-cipher/src/ccm.rs.",
        ccm,
    )
    siv = [rfc5297_a1(read(d, "rfc5297.txt"))] + wycheproof_siv(
        json.loads(read(d, "aes_siv_cmac_test.json"))
    )
    dump(
        out,
        "aes-siv.json",
        "AES-SIV (RFC 5297)",
        "RFC 5297 appendix A.1 and Project Wycheproof testvectors_v1/aes_siv_cmac_test.json, converted by scripts/gen_aead_modes_vectors.py. `ct` is the SIV followed by the ciphertext. RFC 5297 A.2 has three AD strings and is in crates/ic-cipher/src/siv.rs.",
        siv,
    )
    ocb = rfc7253(read(d, "rfc7253.txt"))
    dump(
        out,
        "aes-ocb3.json",
        "AES-OCB3 (RFC 7253)",
        "RFC 7253 appendix A, the sixteen (N,A,P,C) tuples and the 96-bit-tag tuple, converted by scripts/gen_aead_modes_vectors.py. The iterated check at the end of appendix A is in crates/ic-cipher/src/ocb3.rs.",
        ocb,
    )
    xts = (
        linux_xts(read(d, "testmgr.h"))
        + botan_xts(read(d, "botan_xts.vec"))
        + cavp_xts(d)
        + wycheproof_xts(json.loads(read(d, "aes_xts_test.json")))
    )
    dump(
        out,
        "aes-xts.json",
        "AES-XTS (IEEE 1619-2018, SP 800-38E)",
        "IEEE 1619 annex B as printed in Linux crypto/testmgr.h, IEEE's ciphertext-stealing vectors 15 to 18 as Botan's xts.vec carries them (the IEEE text is not freely available), every record of NIST CAVP XTSGenAES128.rsp and XTSGenAES256.rsp (https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/aes/XTSTestVectors.zip, SHA-256 67bb04b018182f65530596786e7783f817d2e56509bf3b1f066609b8e3e29c36, the 128-bit hex tweak format; each carries `direction` and `bits`, the DataUnitLen), and Project Wycheproof testvectors_v1/aes_xts_test.json, converted by scripts/gen_aead_modes_vectors.py. `tweak` is the sixteen-byte tweak value; Wycheproof's 8-byte sector number is padded with zeros.",
        xts,
    )


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])

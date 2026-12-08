"""Generate testvectors/cose-sign1.json: COSE_Sign1 messages made by a second
implementation, for `ic_sig::cose`.

    python -I scripts/gen_cose_vectors.py > testvectors/cose-sign1.json

The CBOR here is written from RFC 8949 section 4.2.1 (core deterministic
encoding) and the COSE structures from RFC 9052 sections 4.2 and 4.4, RFC
9053 section 2.1 (ECDSA as fixed-width r || s), RFC 8230 (RSASSA-PSS, salt
as long as the hash), RFC 9360 (x5chain, label 33) and RFC 9864 (Ed25519,
-19), independently of the Rust; pyca `cryptography` signs. Nothing here is
shared with the code it checks.

Two kinds of case:

- `deterministic`: Ed25519 under EdDSA (-8) and Ed25519 (-19). The whole
  message is a function of the inputs, so the Rust must build the same bytes
  from the same seed, payload, headers and external data, and does.
- `randomized`: ES256, ES384, ES512, PS256, PS384 and PS512. A fresh key
  each, signed by pyca; the Rust must verify the message and build the same
  ToBeSigned (`tbs`) from it.

Every case carries an `x5chain` of real DER certificates for its key, leaf
first, with a P-384 CA, as C2PA uses it; the Rust does not validate them,
and they are here to be carried. Keys and certificates are generated and
discarded: **test keys in a public repository that protect nothing.**

Interoperability vectors from an independent implementation, not values
from a standard. RFC 9052 appendix C.2.1 is the published one, checked in
crates/ic-sig/src/cose/tests.rs.
"""

import datetime
import json
import sys

import cryptography
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.x509.oid import NameOID


# --- RFC 8949 section 4.2.1 core deterministic encoding ---------------------

def head(major, arg):
    if arg < 24:
        return bytes([major << 5 | arg])
    for info, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if arg < 1 << (8 * size):
            return bytes([major << 5 | info]) + arg.to_bytes(size, "big")
    raise ValueError("argument too large")


def enc(value):
    """Encode int, bytes, str, list, dict (keys sorted by encoding), None."""
    if value is None:
        return b"\xf6"
    if isinstance(value, bool):
        return b"\xf5" if value else b"\xf4"
    if isinstance(value, int):
        return head(0, value) if value >= 0 else head(1, -1 - value)
    if isinstance(value, bytes):
        return head(2, len(value)) + value
    if isinstance(value, str):
        raw = value.encode("utf-8")
        return head(3, len(raw)) + raw
    if isinstance(value, list):
        return head(4, len(value)) + b"".join(enc(v) for v in value)
    if isinstance(value, dict):
        items = sorted((enc(k), enc(v)) for k, v in value.items())
        keys = [k for k, _ in items]
        assert len(set(keys)) == len(keys), "duplicate map key"
        return head(5, len(items)) + b"".join(k + v for k, v in items)
    if isinstance(value, Tagged):
        return head(6, value.tag) + enc(value.value)
    raise TypeError(type(value))


class Tagged:
    def __init__(self, tag, value):
        self.tag, self.value = tag, value


# --- COSE ---------------------------------------------------------------

ALGS = {
    "ES256": (-7, ec.SECP256R1(), hashes.SHA256(), 32),
    "ES384": (-35, ec.SECP384R1(), hashes.SHA384(), 48),
    "ES512": (-36, ec.SECP521R1(), hashes.SHA512(), 66),
    "PS256": (-37, 2048, hashes.SHA256(), None),
    "PS384": (-38, 3072, hashes.SHA384(), None),
    "PS512": (-39, 4096, hashes.SHA512(), None),
}


def tbs(protected, external_aad, payload):
    """RFC 9052 section 4.4, Sig_structure for COSE_Sign1."""
    return enc(["Signature1", protected, external_aad, payload])


def sign1(protected_map, unprotected_map, payload, detached, external_aad, sign):
    protected = enc(protected_map)
    to_be_signed = tbs(protected, external_aad, payload)
    signature = sign(to_be_signed)
    message = enc(Tagged(18, [protected, unprotected_map,
                              None if detached else payload, signature]))
    return message, to_be_signed


def x5chain_value(chain):
    """RFC 9360: one certificate as a bstr, several as an array."""
    return chain[0] if len(chain) == 1 else list(chain)


# --- Certificates -------------------------------------------------------

NOW = datetime.datetime(2026, 12, 1, tzinfo=datetime.timezone.utc)


def name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


CA_KEY = ec.generate_private_key(ec.SECP384R1())
CA_CERT = (x509.CertificateBuilder()
           .subject_name(name("IronCrypto COSE test CA"))
           .issuer_name(name("IronCrypto COSE test CA"))
           .public_key(CA_KEY.public_key())
           .serial_number(1)
           .not_valid_before(NOW)
           .not_valid_after(NOW + datetime.timedelta(days=30))
           .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
           .sign(CA_KEY, hashes.SHA384()))
CA_DER = CA_CERT.public_bytes(serialization.Encoding.DER)


def chain_for(public_key, cn):
    leaf = (x509.CertificateBuilder()
            .subject_name(name(cn))
            .issuer_name(CA_CERT.subject)
            .public_key(public_key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(NOW)
            .not_valid_after(NOW + datetime.timedelta(days=30))
            .sign(CA_KEY, hashes.SHA384()))
    return [leaf.public_bytes(serialization.Encoding.DER), CA_DER]


def spki(public_key):
    return public_key.public_bytes(serialization.Encoding.DER,
                                   serialization.PublicFormat.SubjectPublicKeyInfo)


# --- Cases --------------------------------------------------------------

PAYLOAD = b"IronCrypto COSE_Sign1 interoperability payload"


def randomized(alg):
    value, param, hash_alg, scalar = ALGS[alg]
    if scalar is not None:
        key = ec.generate_private_key(param)

        def sign(data):
            r, s = decode_dss_signature(key.sign(data, ec.ECDSA(hash_alg)))
            return r.to_bytes(scalar, "big") + s.to_bytes(scalar, "big")
    else:
        key = rsa.generate_private_key(public_exponent=65537, key_size=param)

        def sign(data):
            return key.sign(data, padding.PSS(mgf=padding.MGF1(hash_alg),
                                              salt_length=hash_alg.digest_size),
                            hash_alg)
    chain = chain_for(key.public_key(), "IronCrypto COSE test signer " + alg)
    detached = alg in ("ES384", "PS256", "ES512")
    aad = b"" if alg in ("ES256", "PS384") else b"external data " + alg.encode()
    # C2PA's shape: alg and x5chain protected, a timestamp unprotected.
    protected = {1: value, 33: x5chain_value(chain)}
    unprotected = {"sigTst2": {"tstTokens": [{"val": b"\x30\x03\x02\x01\x00"}]}}
    message, to_be_signed = sign1(protected, unprotected, PAYLOAD, detached, aad, sign)
    return {
        "kind": "randomized",
        "alg": alg,
        "spki": spki(key.public_key()).hex(),
        "payload": PAYLOAD.hex(),
        "detached": "01" if detached else "00",
        "external_aad": aad.hex(),
        "x5chain": ",".join(c.hex() for c in chain),
        "tbs": to_be_signed.hex(),
        "cose": message.hex(),
    }


def deterministic(alg, seed, detached, aad, chain_len, kid, protected_extra, unprotected_extra):
    value = {"EdDSA": -8, "Ed25519": -19}[alg]
    key = ed25519.Ed25519PrivateKey.from_private_bytes(seed)
    chain = chain_for(key.public_key(), "IronCrypto COSE test signer " + alg)[:chain_len]
    protected = {1: value}
    if chain:
        protected[33] = x5chain_value(chain)
    if kid is not None:
        protected[4] = kid
    protected.update(protected_extra)
    message, to_be_signed = sign1(protected, dict(unprotected_extra), PAYLOAD, detached,
                                  aad, key.sign)
    return {
        "kind": "deterministic",
        "alg": alg,
        "seed": seed.hex(),
        "spki": spki(key.public_key()).hex(),
        "payload": PAYLOAD.hex(),
        "detached": "01" if detached else "00",
        "external_aad": aad.hex(),
        "x5chain": ",".join(c.hex() for c in chain),
        "kid": "" if kid is None else kid.hex(),
        "protected_extra": enc(protected_extra).hex(),
        "unprotected_extra": enc(unprotected_extra).hex(),
        "tbs": to_be_signed.hex(),
        "cose": message.hex(),
    }


def main():
    cases = [randomized(a) for a in ALGS]
    cases += [
        # The bare minimum: alg alone, payload carried.
        deterministic("EdDSA", bytes(range(32)), False, b"", 0, None, {}, {}),
        # C2PA's shape: detached, a two-certificate chain, a timestamp.
        deterministic("EdDSA", bytes([0x5a] * 32), True, b"c2pa claim", 2, None, {},
                      {"sigTst2": {"tstTokens": [{"val": bytes(range(40))}]},
                       "pad": bytes(16)}),
        # RFC 9864's identifier, one certificate as a bare bstr, a kid, and
        # labels whose encodings test the ordering: a large negative, a
        # text label, a nested map, and a two-byte integer.
        deterministic("Ed25519", bytes(range(255, 223, -1)), True, b"", 1, b"key-1",
                      {-70000: b"\x01\x02", "c2pa.ext": {"a": 1, "b": [True, None]},
                       300: "three hundred"},
                      {-1: 0, 24: b"", "x": "y"}),
    ]
    json.dump({
        "algorithm": "COSE_Sign1 (RFC 9052), ES256/384/512, PS256/384/512, EdDSA, Ed25519",
        "source": "scripts/gen_cose_vectors.py with pyca cryptography " + cryptography.__version__
                  + ": CBOR and COSE written independently from RFC 8949 4.2.1, RFC 9052, "
                  "RFC 9053, RFC 8230, RFC 9360 and RFC 9864; keys and certificates generated "
                  "and discarded, test keys that protect nothing.",
        "cases": cases,
    }, sys.stdout, indent=1)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Deterministically recreate the clean ZedSecurePlus signing keystore.

The RSA key and self-signed certificate are derived solely from the
CLEAN_KEYSTORE_PASSWORD secret, so every CI run produces the same signing
identity without storing a long base64 keystore in GitHub secrets.  The
PKCS#12 container itself uses OpenSSL's random salt/IV, so its bytes may
differ between runs; the key and certificate (what Android checks on
update) are identical.

Because this script is public, the password IS the signing key: it must be
a long random secret (>= 24 characters), never a human password.

Usage:  CLEAN_KEYSTORE_PASSWORD=... [CLEAN_KEY_ALIAS=clean] \
            python3 make_keystore.py [output-path]
Output defaults to ./clean.keystore.  Requires only Python 3 stdlib and
the openssl CLI (present on GitHub ubuntu runners).
"""

import base64
import hashlib
import os
import subprocess
import sys
import tempfile

E = 65537
PRIME_BITS = 1024
DOMAIN = b"zedsecureplus-clean-keystore-v1\x00"
SMALL_PRIMES = [
    3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67,
    71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139,
    149, 151, 157, 163, 167, 173, 179, 181, 191, 193, 197, 199, 211, 223,
    227, 229, 233, 239, 241, 251, 257, 263, 269, 271, 277, 281, 283, 293,
    307, 311, 313, 317, 331, 337, 347, 349, 353, 359, 367, 373, 379, 383,
    389, 397, 401, 409, 419, 421, 431, 433, 439, 443, 449, 457, 461, 463,
    467, 479, 487, 491, 499, 503, 509, 521, 523, 541, 547, 557, 563, 569,
    571, 577, 587, 593, 599, 601, 607, 613, 617, 619, 631, 641, 643, 647,
    653, 659, 661, 673, 677, 683, 691, 701, 709, 719, 727, 733, 739, 743,
    751, 757, 761, 769, 773, 787, 797, 809, 811, 821, 823, 827, 829, 839,
    853, 857, 859, 863, 877, 881, 883, 887, 907, 911, 919, 929, 937, 941,
    947, 953, 967, 971, 977, 983, 991, 997,
]


def is_probable_prime(n):
    """Miller-Rabin with fixed bases (deterministic for our candidates)."""
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for a in SMALL_PRIMES[:16]:
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = (x * x) % n
            if x == n - 1:
                break
        else:
            return False
    return True


def derive_prime(password, label):
    """First prime at/after a SHAKE256-derived starting point."""
    seed = hashlib.shake_256(
        DOMAIN + label + b"\x00" + password.encode("utf-8")
    ).digest(PRIME_BITS // 8)
    candidate = int.from_bytes(seed, "big")
    # Top two bits set => product of the two primes is a full 2048 bits.
    candidate |= (1 << (PRIME_BITS - 1)) | (1 << (PRIME_BITS - 2)) | 1
    while True:
        if (candidate - 1) % E != 0 and all(
            candidate % p for p in SMALL_PRIMES
        ) and is_probable_prime(candidate):
            return candidate
        candidate += 2


# --- minimal DER encoding -------------------------------------------------

def der_length(length):
    if length < 0x80:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def tlv(tag, content):
    return bytes([tag]) + der_length(len(content)) + content


def der_int(value):
    raw = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return tlv(0x02, raw)


def der_seq(*items):
    return tlv(0x30, b"".join(items))


def der_set(*items):
    return tlv(0x31, b"".join(items))


def der_oid(arcs):
    raw = bytes([40 * arcs[0] + arcs[1]])
    for arc in arcs[2:]:
        chunk = [arc & 0x7F]
        arc >>= 7
        while arc:
            chunk.append(0x80 | (arc & 0x7F))
            arc >>= 7
        raw += bytes(reversed(chunk))
    return tlv(0x06, raw)


def der_null():
    return b"\x05\x00"


def der_bit_string(content):
    return tlv(0x03, b"\x00" + content)


def der_octet_string(content):
    return tlv(0x04, content)


def der_utf8(text):
    return tlv(0x0C, text.encode("utf-8"))


def der_generalized_time(text):
    return tlv(0x18, text.encode("ascii"))


def der_explicit(number, content):
    return tlv(0xA0 + number, content)


RSA_ENCRYPTION = der_seq(der_oid([1, 2, 840, 113549, 1, 1, 1]), der_null())
SHA256_WITH_RSA = der_seq(der_oid([1, 2, 840, 113549, 1, 1, 11]), der_null())


def build_private_key_pem(p, q):
    n = p * q
    d = pow(E, -1, (p - 1) * (q - 1))
    der = der_seq(
        der_int(0), der_int(n), der_int(E), der_int(d), der_int(p),
        der_int(q), der_int(d % (p - 1)), der_int(d % (q - 1)),
        der_int(pow(q, -1, p)),
    )
    return pem("RSA PRIVATE KEY", der), n, d


def build_certificate_pem(n, d):
    public_key = der_seq(der_int(n), der_int(E))
    name = der_seq(der_set(der_seq(
        der_oid([2, 5, 4, 3]), der_utf8("ZedSecurePlus Clean"))))
    skid = hashlib.sha1(public_key).digest()
    extensions = der_explicit(3, der_seq(
        der_seq(  # basicConstraints CA:TRUE, critical
            der_oid([2, 5, 29, 19]), tlv(0x01, b"\xff"),
            der_octet_string(der_seq(tlv(0x01, b"\xff")))),
        der_seq(  # subjectKeyIdentifier
            der_oid([2, 5, 29, 14]), der_octet_string(der_octet_string(skid))),
    ))
    tbs = der_seq(
        der_explicit(0, der_int(2)),          # version v3
        der_int(1),                            # serial
        SHA256_WITH_RSA,
        name,                                  # issuer
        der_seq(der_generalized_time("20240101000000Z"),
                der_generalized_time("20540101000000Z")),
        name,                                  # subject
        der_seq(RSA_ENCRYPTION, der_bit_string(public_key)),
        extensions,
    )
    # RSA PKCS#1 v1.5 signature over SHA-256 (deterministic).
    digest_info = bytes.fromhex(
        "3031300d060960864801650304020105000420") + hashlib.sha256(tbs).digest()
    key_bytes = (n.bit_length() + 7) // 8
    padding = b"\xff" * (key_bytes - len(digest_info) - 3)
    encoded = b"\x00\x01" + padding + b"\x00" + digest_info
    signature = pow(int.from_bytes(encoded, "big"), d, n).to_bytes(
        key_bytes, "big")
    cert = der_seq(tbs, SHA256_WITH_RSA, der_bit_string(signature))
    return pem("CERTIFICATE", cert), hashlib.sha256(cert).hexdigest()


def pem(label, der):
    body = base64.encodebytes(der).decode("ascii")
    return ("-----BEGIN %s-----\n%s-----END %s-----\n"
            % (label, body, label)).encode("ascii")


def main():
    password = os.environ.get("CLEAN_KEYSTORE_PASSWORD", "")
    if len(password) < 24:
        sys.exit("CLEAN_KEYSTORE_PASSWORD must be a random secret of "
                 "at least 24 characters (it deterministically derives "
                 "the signing key)")
    alias = os.environ.get("CLEAN_KEY_ALIAS", "clean")
    output = (sys.argv[1] if len(sys.argv) > 1
              else os.environ.get("CLEAN_KEYSTORE_PATH", "clean.keystore"))

    p = derive_prime(password, b"p")
    q = derive_prime(password, b"q")
    if p == q:  # cannot happen with distinct labels; fail closed anyway
        sys.exit("derived primes collided")
    if p < q:
        p, q = q, p
    key_pem, n, d = build_private_key_pem(p, q)
    cert_pem, fingerprint = build_certificate_pem(n, d)

    with tempfile.TemporaryDirectory() as tmp:
        key_path = os.path.join(tmp, "key.pem")
        cert_path = os.path.join(tmp, "cert.pem")
        with open(key_path, "wb") as fh:
            fh.write(key_pem)
        os.chmod(key_path, 0o600)
        with open(cert_path, "wb") as fh:
            fh.write(cert_pem)
        env = dict(os.environ, CLEAN_KEYSTORE_PASSWORD=password)
        subprocess.run(
            ["openssl", "pkcs12", "-export",
             "-in", cert_path, "-inkey", key_path,
             "-name", alias, "-out", output,
             "-passout", "env:CLEAN_KEYSTORE_PASSWORD"],
            check=True, env=env)
    print("wrote %s (alias %s, cert SHA-256 %s)"
          % (output, alias, fingerprint))


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""JARPIZ PQC Toolkit v1.0 — enkripsi & tanda tangan tahan-kuantum.

Bukan algoritma kripto baru. Tool ini merangkai standar NIST yang sudah
teruji dan terverifikasi:
  - ML-KEM-768 (FIPS 203) + X25519  -> enkapsulasi kunci hybrid
  - AES-256-GCM                     -> enkripsi file
  - ML-DSA-65  (FIPS 204)          -> tanda tangan digital
  - HKDF-SHA256                     -> derivasi kunci

Aturan emas: jangan bikin kripto sendiri. Semua primitif berasal dari
library `cryptography` (terverifikasi jalan: ML-KEM-768 encaps/decaps,
ML-DSA-65 sign/verify, X25519).

Penggunaan:
  python3 pqc.py keygen  --name alice --out keys/alice
  python3 pqc.py encrypt --keys keys/alice --in rahasia.txt --out rahasia.txt.jpqc
  python3 pqc.py decrypt --keys keys/alice --in rahasia.txt.jpqc --out rahasia.txt
  python3 pqc.py sign    --keys keys/alice --in laporan.pdf --out laporan.pdf.sig
  python3 pqc.py verify  --keys keys/alice --in laporan.pdf --sig laporan.pdf.sig
  python3 pqc.py fingerprint --keys keys/alice

Private key selalu disimpan mode 0600. JANGAN PERNAH kirim private key
ke siapa pun, termasuk lewat chat.
"""

import argparse
import hashlib
import os
import sys

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
    load_der_private_key,
    load_der_public_key,
)

VERSION = "1.0.0"
MAGIC = b"JPQC1"
VER_BYTE = b"\x01"
HKDF_INFO = b"JARPIZ-PQC-HYBRID-v1"
X25519_PUB_LEN = 32
MLKEM768_CT_LEN = 1088
NONCE_LEN = 12
HEADER_LEN = len(MAGIC) + 1 + X25519_PUB_LEN + MLKEM768_CT_LEN + NONCE_LEN

# Nama file kunci di dalam direktori identitas
KEY_FILES = {
    "kem_priv": "kem_private.der",
    "kem_pub": "kem_public.der",
    "dsa_priv": "dsa_private.der",
    "dsa_pub": "dsa_public.der",
    "x_priv": "x_private.der",
    "x_pub": "x_public.der",
}


def fail(msg):
    print(f"ERROR: {msg}", file=sys.stderr)
    sys.exit(1)


def _write(path, data, private=False):
    with open(path, "wb") as f:
        f.write(data)
    if private:
        os.chmod(path, 0o600)


def _priv_bytes(key):
    return key.private_bytes(Encoding.DER, PrivateFormat.PKCS8, NoEncryption())


def _pub_bytes(key):
    return key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)


def _fingerprint(pub_der):
    return hashlib.sha256(pub_der).hexdigest()[:16]


def cmd_keygen(args):
    os.makedirs(args.out, exist_ok=True)
    if os.listdir(args.out) and not args.force:
        fail(f"direktori {args.out} sudah berisi file — pakai --force untuk menimpa")
    kem = MLKEM768PrivateKey.generate()
    dsa = MLDSA65PrivateKey.generate()
    x = x25519.X25519PrivateKey.generate()
    _write(os.path.join(args.out, KEY_FILES["kem_priv"]), _priv_bytes(kem), private=True)
    _write(os.path.join(args.out, KEY_FILES["kem_pub"]), _pub_bytes(kem.public_key()))
    _write(os.path.join(args.out, KEY_FILES["dsa_priv"]), _priv_bytes(dsa), private=True)
    _write(os.path.join(args.out, KEY_FILES["dsa_pub"]), _pub_bytes(dsa.public_key()))
    _write(os.path.join(args.out, KEY_FILES["x_priv"]), _priv_bytes(x), private=True)
    _write(os.path.join(args.out, KEY_FILES["x_pub"]), _pub_bytes(x.public_key()))
    print(f"Identitas '{args.name}' dibuat di {args.out}")
    print(f"  ML-KEM-768 fingerprint : {_fingerprint(_pub_bytes(kem.public_key()))}")
    print(f"  ML-DSA-65  fingerprint : {_fingerprint(_pub_bytes(dsa.public_key()))}")
    print(f"  X25519     fingerprint : {_fingerprint(_pub_bytes(x.public_key()))}")
    print("  Private key tersimpan mode 0600 — jangan dibagikan.")


def _load_priv(directory, kind):
    path = os.path.join(directory, KEY_FILES[kind + "_priv"])
    if not os.path.exists(path):
        fail(f"private key tidak ditemukan: {path}")
    with open(path, "rb") as f:
        return load_der_private_key(f.read(), password=None)


def _load_pub(directory, kind):
    path = os.path.join(directory, KEY_FILES[kind + "_pub"])
    if not os.path.exists(path):
        fail(f"public key tidak ditemukan: {path}")
    with open(path, "rb") as f:
        return load_der_public_key(f.read())


def _derive_key(x_shared, kem_shared):
    hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=HKDF_INFO)
    return hkdf.derive(x_shared + kem_shared)


def cmd_encrypt(args):
    if os.path.exists(args.out) and not args.force:
        fail(f"file {args.out} sudah ada — pakai --force untuk menimpa")
    kem_pub = _load_pub(args.keys, "kem")
    x_pub = _load_pub(args.keys, "x")
    with open(args.infile, "rb") as f:
        plaintext = f.read()
    # Hybrid: ephemeral X25519 + ML-KEM-768 encapsulasi
    eph = x25519.X25519PrivateKey.generate()
    x_shared = eph.exchange(x_pub)
    kem_shared, kem_ct = kem_pub.encapsulate()
    key = _derive_key(x_shared, kem_shared)
    nonce = os.urandom(NONCE_LEN)
    # Public key X25519 mentah 32 byte (bukan DER) agar header ringkas.
    eph_raw = eph.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    header = MAGIC + VER_BYTE + eph_raw + kem_ct + nonce
    ct = AESGCM(key).encrypt(nonce, plaintext, header)
    with open(args.out, "wb") as f:
        f.write(header + ct)
    print(f"Terenkripsi: {args.infile} -> {args.out} ({len(plaintext)} byte)")


def cmd_decrypt(args):
    if os.path.exists(args.out) and not args.force:
        fail(f"file {args.out} sudah ada — pakai --force untuk menimpa")
    kem_priv = _load_priv(args.keys, "kem")
    x_priv = _load_priv(args.keys, "x")
    with open(args.infile, "rb") as f:
        blob = f.read()
    if len(blob) < HEADER_LEN or blob[:5] != MAGIC or blob[5:6] != VER_BYTE:
        fail("bukan file JPQC v1 (magic/version tidak cocok)")
    eph_raw = blob[6:38]
    kem_ct = blob[38:38 + MLKEM768_CT_LEN]
    nonce = blob[38 + MLKEM768_CT_LEN:HEADER_LEN]
    ct = blob[HEADER_LEN:]
    header = blob[:HEADER_LEN]
    eph_pub = x25519.X25519PublicKey.from_public_bytes(eph_raw)
    x_shared = x_priv.exchange(eph_pub)
    kem_shared = kem_priv.decapsulate(kem_ct)
    key = _derive_key(x_shared, kem_shared)
    try:
        plaintext = AESGCM(key).decrypt(nonce, ct, header)
    except InvalidTag:
        fail("dekripsi gagal: data rusak / kunci salah / header diubah")
    with open(args.out, "wb") as f:
        f.write(plaintext)
    print(f"Terdekripsi: {args.infile} -> {args.out} ({len(plaintext)} byte)")


def cmd_sign(args):
    if os.path.exists(args.out) and not args.force:
        fail(f"file {args.out} sudah ada — pakai --force untuk menimpa")
    dsa_priv = _load_priv(args.keys, "dsa")
    with open(args.infile, "rb") as f:
        data = f.read()
    sig = dsa_priv.sign(data)
    _write(args.out, sig)
    print(f"Ditandatangani: {args.infile} -> {args.out} ({len(sig)} byte, ML-DSA-65)")


def cmd_verify(args):
    dsa_pub = _load_pub(args.keys, "dsa")
    with open(args.infile, "rb") as f:
        data = f.read()
    with open(args.sig, "rb") as f:
        sig = f.read()
    try:
        dsa_pub.verify(sig, data)
    except InvalidSignature:
        print("VERIFIKASI GAGAL: tanda tangan tidak cocok / file diubah.")
        sys.exit(2)
    print("VERIFIKASI OK: tanda tangan valid, file tidak diubah.")


def cmd_fingerprint(args):
    for kind, label in (("kem", "ML-KEM-768"), ("dsa", "ML-DSA-65"), ("x", "X25519")):
        pub = _load_pub(args.keys, kind)
        print(f"  {label:11s}: {_fingerprint(_pub_bytes(pub))}")


def build_parser():
    p = argparse.ArgumentParser(
        prog="pqc",
        description="JARPIZ PQC Toolkit — enkripsi & tanda tangan tahan-kuantum (NIST FIPS 203/204).",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    sub = p.add_subparsers(dest="cmd", required=True)

    k = sub.add_parser("keygen", help="buat identitas kunci baru (ML-KEM-768 + ML-DSA-65 + X25519)")
    k.add_argument("--name", required=True)
    k.add_argument("--out", required=True, help="direktori identitas")
    k.add_argument("--force", action="store_true")
    k.set_defaults(func=cmd_keygen)

    e = sub.add_parser("encrypt", help="enkripsi file (hybrid X25519 + ML-KEM-768, AES-256-GCM)")
    e.add_argument("--keys", required=True, help="direktori identitas penerima")
    e.add_argument("--in", dest="infile", required=True)
    e.add_argument("--out", required=True)
    e.add_argument("--force", action="store_true")
    e.set_defaults(func=cmd_encrypt)

    d = sub.add_parser("decrypt", help="dekripsi file .jpqc")
    d.add_argument("--keys", required=True, help="direktori identitas penerima")
    d.add_argument("--in", dest="infile", required=True)
    d.add_argument("--out", required=True)
    d.add_argument("--force", action="store_true")
    d.set_defaults(func=cmd_decrypt)

    s = sub.add_parser("sign", help="tanda tangani file (ML-DSA-65)")
    s.add_argument("--keys", required=True)
    s.add_argument("--in", dest="infile", required=True)
    s.add_argument("--out", required=True)
    s.add_argument("--force", action="store_true")
    s.set_defaults(func=cmd_sign)

    v = sub.add_parser("verify", help="verifikasi tanda tangan ML-DSA-65")
    v.add_argument("--keys", required=True)
    v.add_argument("--in", dest="infile", required=True)
    v.add_argument("--sig", required=True)
    v.set_defaults(func=cmd_verify)

    f = sub.add_parser("fingerprint", help="tampilkan sidik jari kunci publik")
    f.add_argument("--keys", required=True)
    f.set_defaults(func=cmd_fingerprint)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()

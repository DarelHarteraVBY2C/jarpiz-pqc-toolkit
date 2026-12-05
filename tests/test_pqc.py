"""Tes JARPIZ PQC Toolkit — round-trip, anti-rusak, dan CLI end-to-end.

Jalankan:  python3 -m unittest discover -s tests -v
Butuh:     library `cryptography` (lihat requirements.txt).
"""

import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pqc  # noqa: E402

CLI = [sys.executable, os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "pqc.py")]


def run_cli(*args, expect=0):
    r = subprocess.run(CLI + list(args), capture_output=True, text=True)
    assert r.returncode == expect, f"CLI {args} exit {r.returncode}: {r.stderr}"
    return r


class TestHybrid(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.keys = os.path.join(self.tmp.name, "alice")
        run_cli("keygen", "--name", "alice", "--out", self.keys)
        self.plain = os.path.join(self.tmp.name, "rahasia.txt")
        with open(self.plain, "wb") as f:
            f.write("Dokumen rahasia Jarpiz — tahan kuantum.\n".encode() * 10)

    def tearDown(self):
        self.tmp.cleanup()

    def test_keygen_files_and_perms(self):
        for name in pqc.KEY_FILES.values():
            self.assertTrue(os.path.exists(os.path.join(self.keys, name)), name)
        for name in ("kem_private.der", "dsa_private.der", "x_private.der"):
            mode = oct(os.stat(os.path.join(self.keys, name)).st_mode & 0o777)
            self.assertEqual(mode, "0o600", f"{name} harus mode 0600, dapat {mode}")

    def test_encrypt_decrypt_roundtrip(self):
        enc = self.plain + ".jpqc"
        dec = os.path.join(self.tmp.name, "balik.txt")
        run_cli("encrypt", "--keys", self.keys, "--in", self.plain, "--out", enc)
        run_cli("decrypt", "--keys", self.keys, "--in", enc, "--out", dec)
        with open(dec, "rb") as f, open(self.plain, "rb") as g:
            self.assertEqual(f.read(), g.read())

    def test_tampered_ciphertext_fails(self):
        enc = self.plain + ".jpqc"
        run_cli("encrypt", "--keys", self.keys, "--in", self.plain, "--out", enc)
        with open(enc, "rb") as f:
            blob = bytearray(f.read())
        blob[-1] ^= 0x01  # rusak 1 byte di ciphertext
        bad = os.path.join(self.tmp.name, "rusak.jpqc")
        with open(bad, "wb") as f:
            f.write(bytes(blob))
        r = subprocess.run(CLI + ["decrypt", "--keys", self.keys, "--in", bad,
                                  "--out", os.path.join(self.tmp.name, "x")],
                           capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)

    def test_tampered_header_fails(self):
        enc = self.plain + ".jpqc"
        run_cli("encrypt", "--keys", self.keys, "--in", self.plain, "--out", enc)
        with open(enc, "rb") as f:
            blob = bytearray(f.read())
        blob[100] ^= 0x01  # rusak 1 byte di header (AAD ikut terikat)
        bad = os.path.join(self.tmp.name, "rusak2.jpqc")
        with open(bad, "wb") as f:
            f.write(bytes(blob))
        r = subprocess.run(CLI + ["decrypt", "--keys", self.keys, "--in", bad,
                                  "--out", os.path.join(self.tmp.name, "x")],
                           capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)

    def test_wrong_recipient_fails(self):
        bob = os.path.join(self.tmp.name, "bob")
        run_cli("keygen", "--name", "bob", "--out", bob)
        enc = self.plain + ".jpqc"
        run_cli("encrypt", "--keys", self.keys, "--in", self.plain, "--out", enc)
        r = subprocess.run(CLI + ["decrypt", "--keys", bob, "--in", enc,
                                  "--out", os.path.join(self.tmp.name, "x")],
                           capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)

    def test_sign_verify_roundtrip(self):
        sig = self.plain + ".sig"
        run_cli("sign", "--keys", self.keys, "--in", self.plain, "--out", sig)
        r = run_cli("verify", "--keys", self.keys, "--in", self.plain, "--sig", sig)
        self.assertIn("VERIFIKASI OK", r.stdout)

    def test_tampered_file_fails_verify(self):
        sig = self.plain + ".sig"
        run_cli("sign", "--keys", self.keys, "--in", self.plain, "--out", sig)
        changed = os.path.join(self.tmp.name, "diubah.txt")
        with open(changed, "wb") as f:
            f.write(b"isi sudah diubah")
        r = subprocess.run(CLI + ["verify", "--keys", self.keys, "--in", changed,
                                  "--sig", sig], capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("GAGAL", r.stdout + r.stderr)

    def test_fingerprint_stable(self):
        r1 = run_cli("fingerprint", "--keys", self.keys)
        r2 = run_cli("fingerprint", "--keys", self.keys)
        self.assertEqual(r1.stdout, r2.stdout)
        self.assertIn("ML-KEM-768", r1.stdout)


if __name__ == "__main__":
    unittest.main()

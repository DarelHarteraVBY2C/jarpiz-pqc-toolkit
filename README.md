<div align="center">

# 🛡️ JARPIZ PQC Toolkit

### Post-quantum file encryption & digital signatures — hybrid, verified, no new crypto.

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![Tests](https://github.com/DarelHarteraVBY2C/jarpiz-pqc-toolkit/actions/workflows/tests.yml/badge.svg)](https://github.com/DarelHarteraVBY2C/jarpiz-pqc-toolkit/actions/workflows/tests.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-gold.svg)](LICENSE)
[![PQC: ML-KEM-768](https://img.shields.io/badge/PQC-ML--KEM--768-00E599.svg)](https://csrc.nist.gov/pubs/fips/203/final)
[![PQC: ML-DSA-65](https://img.shields.io/badge/PQC-ML--DSA--65-00D4FF.svg)](https://csrc.nist.gov/pubs/fips/204/final)
[![Hybrid: X25519 + ML-KEM](https://img.shields.io/badge/Hybrid-X25519%20%2B%20ML--KEM-8A2BE2.svg)](#how-it-works)

**Built by [JeanTzy](https://github.com/DarelHarteraVBY2C) & JARPIZ — December 2026**

*Encrypt today what a quantum computer must never read tomorrow.*

</div>

---

## Why this exists

December 2026 made the quantum threat concrete, twice in one week:

- **Dec 2, 2026** — Quantinuum demonstrated the industry's first universal fault-tolerant logical computation with real-time GPU decoding on its 98-qubit Helios system.
- **Nov 30, 2026** — Anthropic published lattice-cryptography research (found with unreleased Claude models) showing a theoretical quantum attack on the structured lattices behind the ML-KEM / ML-DSA post-quantum standards. Anthropic itself stressed the attack has **no practical impact on deployed systems today** — but it lowered long-term confidence in structured lattices.
- **Dec 2, 2026** — the NSA, CISA and eight major tech companies jointly urged an accelerated migration to post-quantum cryptography, while assessing there is **no immediate, widespread threat**.

The real danger is not a quantum computer breaking your files today. It is **harvest now, decrypt later**: an adversary records your encrypted data now and decrypts it years later, once a cryptographically relevant quantum computer exists. The defense is to migrate to post-quantum cryptography **before** that day — and to do it in hybrid mode, so a future break of either the classical or the post-quantum half alone is not enough.

This toolkit is a working, tested answer to that: file encryption and signatures built on NIST-standardized post-quantum algorithms, combined with battle-tested classical cryptography.

## What it does

| Command | What happens | Standard |
|---|---|---|
| `keygen` | Generates one identity: ML-KEM-768 + ML-DSA-65 + X25519 keypairs | FIPS 203 / 204 |
| `encrypt` | Hybrid-encrypts a file for a recipient (only their private key opens it) | ML-KEM-768 + X25519 → HKDF → AES-256-GCM |
| `decrypt` | Decrypts a `.jpqc` file, failing loudly on any tampering | AES-256-GCM auth tag |
| `sign` | Signs a file with a post-quantum signature | ML-DSA-65 (FIPS 204) |
| `verify` | Verifies a signature — detects any change to the file | ML-DSA-65 |
| `fingerprint` | Shows SHA-256 fingerprints of the public keys | — |

## How it works

```mermaid
flowchart LR
    A[Recipient public keys] --> B[Ephemeral X25519]
    A --> C[ML-KEM-768 encapsulate]
    B --> D[HKDF-SHA256]
    C --> D
    D --> E[AES-256-GCM]
    E --> F[".jpqc file"]
```

**Hybrid key agreement.** The sender generates an ephemeral X25519 keypair and a ML-KEM-768 encapsulation against the recipient's public key. Both shared secrets are combined with HKDF-SHA256 into a single AES-256 key. An attacker must break **both** X25519 (classical) **and** ML-KEM-768 (post-quantum) to recover the file key.

**Authenticated envelope.** The `.jpqc` file format binds the entire header as AES-GCM additional authenticated data (AAD) — flipping a single bit anywhere, header or ciphertext, makes decryption fail.

```
[magic "JPQC1" 5B][ver 1B][ephemeral X25519 pub 32B]
[ML-KEM-768 ciphertext 1088B][nonce 12B][AES-GCM ciphertext + tag]
```

## Quickstart

```bash
git clone https://github.com/DarelHarteraVBY2C/jarpiz-pqc-toolkit.git
cd jarpiz-pqc-toolkit

python3 -m venv .venv
.venv/bin/pip install -r requirements.txt

# 1. Create an identity (private keys are stored mode 0600)
python3 pqc.py keygen --name alice --out keys/alice

# 2. Encrypt a file for Alice
python3 pqc.py encrypt --keys keys/alice --in secret.txt --out secret.txt.jpqc

# 3. Decrypt it (only Alice's private key works)
python3 pqc.py decrypt --keys keys/alice --in secret.txt.jpqc --out secret.txt

# 4. Sign & verify a file
python3 pqc.py sign   --keys keys/alice --in report.pdf --out report.pdf.sig
python3 pqc.py verify --keys keys/alice --in report.pdf --sig report.pdf.sig
# → VERIFIKASI OK: tanda tangan valid, file tidak diubah.

# 5. Fingerprints of the public keys
python3 pqc.py fingerprint --keys keys/alice
```

Requirements: Python 3.10+ and `cryptography>=45` (verified working on `cryptography` 51.0.1). No other dependencies. No network calls — the tool is fully offline.

## Security model

**What it protects against**

| Threat | Defense |
|---|---|
| Future quantum computer (Shor) | ML-KEM-768 + ML-DSA-65 (NIST FIPS 203/204) |
| Classical attacker today | X25519 + AES-256-GCM |
| "Harvest now, decrypt later" | Post-quantum half of the hybrid |
| Tampered ciphertext or header | AES-GCM authentication tag + AAD-bound header |
| Wrong recipient key | Decryption fails (both KEM halves must agree) |
| Forged or altered files | ML-DSA-65 signatures |

**Honest limits — read before trusting it**

- **This is not new cryptography.** Every primitive comes from the `cryptography` library (OpenSSL/Rust). The toolkit's security is exactly the security of the NIST standards it composes. Anyone selling "unbreakable crypto I invented myself" is selling snake oil — including us, if we ever claimed that.
- **Structured lattices carry long-term uncertainty.** Anthropic's November 2026 research is a limited signal that weaknesses in structured lattices *could* be found in the future. That is precisely why this toolkit is **hybrid**, not PQC-only: a break of ML-KEM alone does not expose your files.
- **Private keys are stored unencrypted** (mode `0600`). Guard them like any private key. Never send a private key to anyone — including in chat.
- **Files are read fully into memory** — not suited for multi-gigabyte files yet.
- **This is not a protocol migration.** It does not make Bitcoin, Solana, or TLS post-quantum — that is the chains' and vendors' job (e.g. Bitcoin BIP-360, Solana's PQ target of March 2027). This tool protects *your files* today.

## Testing

```bash
python3 -m unittest discover -s tests -v
```

8 tests, all passing:

- ✅ Hybrid encrypt → decrypt round-trip (byte-identical)
- ✅ Tampered ciphertext → decryption fails
- ✅ Tampered header → decryption fails (AAD binding)
- ✅ Wrong recipient's keys → decryption fails
- ✅ Sign → verify round-trip
- ✅ Altered file → signature verification fails
- ✅ Key generation creates all 6 key files, private keys mode `0600`
- ✅ Fingerprints are stable and deterministic

CI runs the same suite on Python 3.10–3.13 on every push.

## Roadmap

- [ ] Passphrase-protected private keys (`--password`)
- [ ] Streaming encryption for large files
- [ ] SLH-DSA (stateless hash-based signatures) as an alternative signer
- [ ] Key exchange over a simple file-based handshake
- [ ] Quantum-exposure scanner for wallets & addresses (companion tool)

## Contributing

Issues and pull requests are welcome. Security reports: please open an issue — do **not** include private keys or real secrets in any report.

## License

MIT License — Copyright (c) 2026 **JeanTzy & JARPIZ**. See [LICENSE](LICENSE).

---

<div align="center">

*Built in December 2026, in the week quantum computing went viral — so your files stay yours when the future arrives.*

</div>

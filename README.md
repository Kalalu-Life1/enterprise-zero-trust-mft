[![Enterprise MFT DevSecOps CI](https://github.com/Kalalu-Life1/enterprise-zero-trust-mft/actions/workflows/mft-ci.yml/badge.svg)](https://github.com/Kalalu-Life1/enterprise-zero-trust-mft/actions/workflows/mft-ci.yml)

# Enterprise Zero-Trust Managed File Transfer (MFT) Platform

A production-grade, bidirectional B2B Managed File Transfer (MFT) gateway built with **SFTPGo v2.7**, **Post-Quantum Hybrid SSH (`mlkem768x25519-sha256`)**, **4096-bit OpenPGP Non-Repudiation**, and **SIEM-ready JSONL Observability**.

## Architecture Overview

```text
[External Partner: AcmeMfg]
       │  Post-Quantum SFTP (mlkem768x25519-sha256) + ED25519 Key Auth
       ▼
[MFT Edge Gateway: SFTPGo v2.7 Container]
       ├──► Inbound Upload Event ({{.FsPath}}, {{.Name}})
       ├──► Thread-Safe Worker (mktemp isolated)
       ├──► PGP Fingerprint Pinning (VALIDSIG) & Decryption
       ├──► SHA-256 Non-Repudiation Checksum
       ├──► Zero-Trust Quarantine (Unencrypted / Forged / Corrupt files)
       ├──► Clean EDI 850 -> /erp-staging (SAP/Oracle Ingestion)
       └──► Closed-Loop Outbound EDI 997 (Signed & Encrypted -> /outbound)
```

## Production Security Controls
* **Quantum-Safe Transport:** Negotiates `mlkem768x25519-sha256` hybrid key exchange to defend against "store now, decrypt later" attacks.
* **Zero-Password Authentication:** Enforces ED25519 asymmetric SSH keys with chroot directory isolation (`/srv/sftpgo/data/acme_inbound`).
* **Cryptographic Non-Repudiation:** Verifies GnuPG machine-readable `VALIDSIG` tokens pinned to the trading partner's exact 40-character PGP primary fingerprint before decryption.
* **Concurrency & RCE Protection:** Uses per-process `mktemp` status files (eliminating race conditions under burst loads) and infrastructure-level command allowlisting (`enabled_commands`).
* **End-to-End Traceability:** Every inbound order (`SUCCESS`) and outbound acknowledgment (`ACK_SENT`) shares a unified UUID `correlation_id` in `logs/mft_audit.jsonl`.

## Operations & Quick Start
1. **Start Gateway:** `docker compose up -d`
2. **Inspect Live Audit Stream:** `tail -f logs/mft_audit.jsonl`
3. **Trace a Transaction by Correlation ID:** `grep "<CORRELATION_ID>" logs/mft_audit.jsonl`
4. **Inspect Quarantined Payloads:** `ls -la quarantine/`

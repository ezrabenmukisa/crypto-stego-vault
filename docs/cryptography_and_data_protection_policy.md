# Cryptographic Controls & Data Protection Policy

**Document ID:** SEC-POL-CRYPTO-001  
**Effective Date:** December 2026  
**Scope:** All application authentication stores, file transfers, backups, and sensitive communications.

---

## Purpose
To establish mandatory cryptographic standards that protect data **confidentiality**, **integrity**, and **authenticity**, while eliminating weak or deprecated algorithms vulnerable to collision, rainbow-table, or brute-force attacks.

## Password Storage & Authentication Standards
* **Prohibited Algorithms:** Unsalted hashes and legacy algorithms—including **MD5** and **SHA-1**—are strictly forbidden for password storage.
* **Mandatory Salting:** Every user credential must be combined with a unique, cryptographically secure random salt (**CSPRNG**, minimum 128 bits / 16 bytes) prior to hashing.
* **Key Derivation:** Passwords must be hashed using a memory-hard or computationally stretched key derivation function (**PBKDF2-HMAC-SHA256** with $\ge 600,000$ iterations, or **Argon2id**).
* **Constant-Time Verification:** Credential comparisons must use constant-time functions (`hmac.compare_digest`) to prevent timing side-channel attacks.

## Data Integrity & Message Authentication
* **File Checksums:** All critical configuration files, software releases, and forensic evidence artifacts must generate a **SHA-256** or **SHA-512** digest prior to storage or transmission.
* **Authenticated Messages:** Inter-service messages and sensitive transfers requiring origin verification must append an **HMAC-SHA256** tag or an **ECDSA** digital signature.

## Encryption & Key Exchange Standards
* **Symmetric Encryption:** Sensitive files at rest and in transit must be encrypted using **AES-256-GCM** (Authenticated Encryption with Associated Data) with a unique 96-bit random nonce per encryption operation.
* **Asymmetric Key Exchange & Signing:** Session key agreement must use **Elliptic Curve Diffie-Hellman (ECDH, P-256)** paired with **HKDF-SHA256**, and digital signatures must use **ECDSA**.
* **Private Key Protection:** Private keys (`.pem`, `.key`) must never be committed to version control repositories or transmitted over unencrypted channels.

## Covert Transport & Data Obscuration
* Where operational security requires concealing the existence of sensitive incident-response indicators, payloads must first be encrypted with **AES-256-GCM** before embedding into lossless or JPEG carrier media (`Steghide`).

## Compliance & Enforcement
* Automated repository secret scanning and `.gitignore` rules must block private keys from entering source control.
* Non-compliant systems using MD5 or SHA-1 for security controls must be remediated immediately upon discovery.

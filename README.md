# Cryptography & Steganography

A practical cybersecurity project combining core concepts from **Cisco Network Defense** and **Cisco Cyber Threat Management**—covering password hashing, CSPRNG salting, lookup/rainbow-table attack simulations, SHA-256/512 file integrity, HMAC, AES-256-GCM encryption, Elliptic Curve Cryptography (ECDH/ECDSA), and JPEG steganography (`Steghide`).

> **Governance Document:** Read the full [Cryptographic Controls & Data Protection Policy](docs/Cryptography_and_Data_Protection_Policy.md) enforced across this repository.

---

## Project Architecture & Mapped Security Concepts

| Module | File(s) | Security Concepts Implemented |
| :--- | :--- | :--- |
| **1. Credential Security & Cracking Lab** | `vault/auth_store.py`<br>`demos/hash_crack_lab.py` | Unsalted MD5/SHA-1 vulnerabilities, CSPRNG (`secrets`) 128-bit salting, PBKDF2-HMAC-SHA256 key stretching, constant-time verification, and precomputed lookup/dictionary attack simulation. |
| **2. File Integrity & Hybrid Encryption** | `vault/crypto_engine.py`<br>`demos/file_crypto_lab.py` | SHA-256 & SHA-512 checksums, HMAC-SHA256, AES-256-GCM authenticated encryption, ECDH key exchange, ECDSA digital signatures, and ciphertext tampering detection. |
| **3. Encrypted JPEG Steganography** | `vault/stego_engine.py`<br>`demos/stego_vault_lab.py` | 6-stage steganography workflow (Prepare Cover $\rightarrow$ Identify Data $\rightarrow$ Encrypt $\rightarrow$ Embed via `Steghide` $\rightarrow$ Extract $\rightarrow$ Verify SHA-256 hash). |
| **4. Governance & Policy** | `docs/Cryptography_and_Data_Protection_Policy.md` | Formal organizational policy enforcing approved cryptographic primitives, salting rules, and key management hygiene. |

---

## Lab Execution & Verification

### 1. Password Hashing, CSPRNG Salting & Lookup Table Attack
Demonstrates instant sub-millisecond cracking of unsalted MD5/SHA-1 hashes via precomputed lookup tables versus complete resistance from CSPRNG-salted PBKDF2 hashes.
![Password Hashing Demo](screenshots/01_password_hashing_crack_demo.png)

### 2. File Integrity, HMAC, ECDH Key Exchange & AES-256-GCM
Demonstrates Alice and Bob deriving a shared AES-256 key via Elliptic Curve Diffie-Hellman, signing with ECDSA, verifying SHA-256 hashes, and rejecting tampered ciphertext.
![File Crypto Demo](screenshots/02_file_crypto_integrity_demo.png)

### 3. AES-256 Encrypted Payload Embedded in JPEG (`Steghide`)
Demonstrates encrypting an IOC alert with AES-256-GCM, embedding it inside a JPEG cover image (`samples/cover_photo.jpg`), and extracting + verifying its SHA-256 digest intact.
![Steganography Vault Demo](screenshots/03_steganography_vault_demo.png)

---

## How to Run Locally (Ubuntu / Linux / macOS)

```bash
# 1. Install Steghide (Ubuntu/Debian)
sudo apt update && sudo apt install -y python3-venv steghide

# 2. Set up virtual environment & dependencies
python3 -m venv .venv
source .venv/bin/activate
pip install cryptography

# 3. Run the three lab demonstrations
python3 demos/hash_crack_lab.py
python3 demos/file_crypto_lab.py
python3 demos/stego_vault_lab.py

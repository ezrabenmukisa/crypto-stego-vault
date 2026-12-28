# Cryptography - Hashing, Encryption & Steganography

In this project, I implemented cryptographic and data protection concepts from **Cisco Network Defense** and **Cisco Cyber Threat Management**, demonstrating *why* older security practices fail against real attacks and how modern defenses—**SHA-256/512**, **PBKDF2**, **HMAC**, **AES-256-GCM**, **Elliptic Curve Cryptography**, and **JPEG Steganography**—protect data from end to end.

> **Governance Document:** Read the full [Cryptographic Controls & Data Protection Policy](docs/cryptography_and_data_protection_policy.md) enforced across this repository.

---

## Concepts:

### 1. Hashing & Password Security (Integrity)
Hashing passes data through a one-way mathematical function to produce a fixed-length digital fingerprint (a **hash**). If even a single character changes, the entire hash changes—proving whether data has been corrupted or tampered with (**Integrity**).

* **Where legacy hashing fails:** Older algorithms like **MD5** and **SHA-1** are mathematically broken and vulnerable to collisions. Worse, when systems store user passwords as plain, unsalted hashes, attackers don't need to reverse the math. Because common passwords always produce the exact same hash, an attacker can crack stolen password databases in fractions of a millisecond using precomputed **lookup/rainbow tables**.
* **How I fixed it (`vault/auth_store.py` & `demos/hash_crack_lab.py`):** First, I upgraded to the **SHA-2** family. Second, before hashing any password, I generate a unique 128-bit random string (**salt**) using Python's cryptographically secure `secrets` module (CSPRNG), ensuring two users with the exact same password end up with completely different hashes. Finally, I run **PBKDF2-HMAC-SHA256** for **600,000 iterations** (key stretching), turning an instant microsecond lookup into a slow, computationally painful brute-force problem.

### 2. Encryption (Authenticity & Confidentiality)
A plain SHA-256 hash proves a file wasn't accidentally corrupted, but because anyone can run SHA-256, it cannot prove *who* sent it. Similarly, hashing alone cannot hide sensitive files from unauthorized eyes.

* **Proving origin with HMAC:** To guarantee both **Integrity** and **Authenticity**, I implemented **HMAC-SHA256**, which mixes a shared secret key into the hashing process. Without that secret key, an attacker cannot forge a valid tag after tampering with a message.
* **Symmetric vs. Asymmetric Encryption (`vault/crypto_engine.py` & `demos/file_crypto_lab.py`):** To protect **Confidentiality**, I combined two forms of encryption:
  * **Asymmetric Encryption (ECDH & ECDSA):** Uses a public/private key pair so two parties can safely agree on a shared secret over an untrusted network (Elliptic Curve Diffie-Hellman) and sign data to prove authenticity (Elliptic Curve Digital Signature Algorithm).
  * **Symmetric Encryption (AES-256-GCM):** Uses that shared secret key to encrypt bulk data at high speed. Unlike older cipher modes, **GCM (Galois/Counter Mode)** provides *authenticated encryption*—automatically detecting and rejecting any ciphertext that has been altered in transit.

### 3. Stealth Delivery with Steganography
Encryption makes a secret unreadable, but sending an encrypted binary file (`payload.enc`) immediately tells an observer that you are hiding something. **Steganography** solves this by hiding the very *existence* of the secret inside an ordinary carrier file.

* **Defense in Depth (`vault/stego_engine.py` & `demos/stego_vault_lab.py`):** Relying on steganography alone is risky if someone inspects the carrier file. Instead, I built a full defense-in-depth pipeline: I take a sensitive threat intelligence alert, record its baseline **SHA-256** fingerprint, encrypt it with **AES-256-GCM**, and embed the encrypted payload inside a normal JPEG photograph (`samples/cover_photo.jpg`) using **`Steghide`**. On the receiving end, the script extracts the hidden payload, decrypts it, and verifies that the final SHA-256 hash matches the original down to the last bit.

---

## Project Architecture & Mapped Security Concepts

| Module | File(s) | Security Concepts Implemented |
| :--- | :--- | :--- |
| **1. Credential Security & Cracking Lab** | `vault/auth_store.py`<br>`demos/hash_crack_lab.py` | Unsalted MD5/SHA-1 vulnerabilities, CSPRNG (`secrets`) 128-bit salting, PBKDF2-HMAC-SHA256 key stretching (600,000 iterations), constant-time verification (`hmac.compare_digest`), and precomputed lookup/dictionary attack simulation. |
| **2. File Integrity & Hybrid Encryption** | `vault/crypto_engine.py`<br>`demos/file_crypto_lab.py` | SHA-256 & SHA-512 checksums, HMAC-SHA256, AES-256-GCM authenticated encryption, ECDH key exchange, ECDSA digital signatures, and ciphertext tampering detection. |
| **3. Encrypted JPEG Steganography** | `vault/stego_engine.py`<br>`demos/stego_vault_lab.py` | End-to-end steganography workflow (Baseline SHA-256 -> AES-256-GCM Encryption -> Embed via `Steghide` -> Extract -> Decrypt -> Verify SHA-256 hash). |
| **4. Governance & Policy** | `docs/cryptography_and_data_protection_policy.md` | Formal security policy enforcing approved cryptographic primitives, salting standards, and key management hygiene. |

---

## Execution & Verification

### 1. Password Hashing, CSPRNG Salting & Lookup Table Attack
Demonstrates instant sub-millisecond cracking of unsalted MD5 and SHA-1 hashes via precomputed lookup tables, contrasted against complete resistance from CSPRNG-salted, 600,000-iteration PBKDF2 hashes.
![Password Hashing Demo](screenshots/01_password_hashing_crack_demo.png)

### 2. File Integrity, HMAC, ECDH Key Exchange & AES-256-GCM
Demonstrates deriving a shared AES-256 key via Elliptic Curve Diffie-Hellman, signing payloads with ECDSA, verifying SHA-256 hashes, and automatically rejecting tampered ciphertext.
![File Crypto Demo](screenshots/02_file_crypto_integrity_demo.png)

### 3. AES-256 Encrypted Payload Embedded in JPEG (`Steghide`)
Demonstrates encrypting an IOC alert with AES-256-GCM, embedding it inside a JPEG cover image (`samples/cover_photo.jpg`), and extracting and verifying its SHA-256 digest intact.
![Steganography Vault Demo](screenshots/03_steganography_vault_demo.png)

---

## How to Run Locally (Linux / macOS)

```bash
# 1. Install Steghide (Ubuntu/Debian)
sudo apt update && sudo apt install -y python3-venv steghide

# (On macOS via Homebrew)
# brew install steghide

# 2. Set up virtual environment & dependencies
python3 -m venv .venv
source .venv/bin/activate
pip install cryptography

# 3. Run the three lab demonstrations
python3 demos/hash_crack_lab.py
python3 demos/file_crypto_lab.py
python3 demos/stego_vault_lab.py
```

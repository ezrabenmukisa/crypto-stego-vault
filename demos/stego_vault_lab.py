import os
import sys
from pathlib import Path

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from vault.crypto_engine import (
    compute_file_hash,
    decrypt_file_aes,
    encrypt_file_aes,
    generate_aes_key,
)
from vault.stego_engine import (
    embed_steghide,
    extract_steghide,
)

def run_demo():
    samples = Path("/Users/mukisabenezra/Cyber/crypto-stego-vault/samples")
    cover_jpg = samples / "cover_photo.jpg"

    if not cover_jpg.exists():
        raise FileNotFoundError(f"Place your downloaded JPEG at {cover_jpg} first!")

    print("=" * 65)
    print("  CRYPTOGRAPHY + JPEG STEGANOGRAPHY (STEGHIDE) ")
    print("=" * 65)

    # Step 1: Identify Secret Data & Encrypt it with AES-256-GCM
    secret_txt = samples / "top_secret_intel.txt"
    secret_txt.write_text("IOC ALERT: Block C2 IP 198.51.100.42 on Perimeter Firewall.\n")

    aes_key = generate_aes_key()
    encrypted_bin = samples / "payload.enc"
    orig_hash = encrypt_file_aes(str(secret_txt), str(encrypted_bin), aes_key)
    print(f"\n[1] Secret File Encrypted with AES-256-GCM")
    print(f"    Original Plaintext SHA-256: {orig_hash}")

    # Step 2: Embed Encrypted File into Your Cover JPEG via Steghide
    stego_jpg = samples / "stego_photo.jpg"
    embed_steghide(str(cover_jpg), str(encrypted_bin), str(stego_jpg), passphrase="VaultStegoPass2026!")

    print(f"\n[2] Steghide Embedding Complete (JPEG)")
    print(f"    Cover JPEG SHA-256: {compute_file_hash(str(cover_jpg))[:32]}...")
    print(f"    Stego JPEG SHA-256: {compute_file_hash(str(stego_jpg))[:32]}... (Hidden payload embedded)")

    # Step 3: Extract Payload & Decrypt on Receiver Side
    extracted_from_jpg = samples / "extracted_jpg.enc"
    extract_steghide(str(stego_jpg), str(extracted_from_jpg), passphrase="VaultStegoPass2026!")
    recovered_jpg_txt = samples / "recovered_from_jpg.txt"
    jpg_hash = decrypt_file_aes(str(extracted_from_jpg), str(recovered_jpg_txt), aes_key)

    print(f"\n[3] Extraction, Decryption & Integrity Verification")
    print(f"    SHA-256 Matches Original: {orig_hash == jpg_hash}")
    print(f"    Recovered Message: {recovered_jpg_txt.read_text().strip()}\n")

if __name__ == "__main__":
    run_demo()

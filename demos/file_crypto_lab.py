import os
import sys
from pathlib import Path

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from vault.crypto_engine import (
    compute_file_hash,
    compute_file_hmac,
    decrypt_file_aes,
    derive_shared_aes_key,
    encrypt_file_aes,
    generate_ecc_keypair,
    sign_file_ecdsa,
    verify_file_hmac,
    verify_signature_ecdsa,
)

def run_demo():
    samples = Path("/Users/mukisabenezra/Cyber/crypto-stego-vault/samples")
    samples.mkdir(exist_ok=True)

    print("=" * 65)
    print("  FILE INTEGRITY, HMAC, ECC KEY EXCHANGE & AES ENCRYPTION LAB")
    print("=" * 65)

    # 1. Create a sample confidential document
    secret_doc = samples / "incident_plan.txt"
    secret_doc.write_text("CONFIDENTIAL: Isolate VLAN 20 and rotate firewall ACLs at 02:00 UTC.\n")

    sha256_before = compute_file_hash(str(secret_doc), "sha256")
    sha512_before = compute_file_hash(str(secret_doc), "sha512")
    print(f"\n[1] Original File: {secret_doc.name}")
    print(f"    SHA-256: {sha256_before}")
    print(f"    SHA-512: {sha512_before[:64]}...")

    # 2. HMAC verification with a shared key
    hmac_key = b"shared-soc-team-secret-key-2026"
    tag = compute_file_hmac(str(secret_doc), hmac_key)
    print(f"\n[2] HMAC-SHA256 Tag: {tag}")
    print(f"    HMAC Verified: {verify_file_hmac(str(secret_doc), hmac_key, tag)}")

    # 3. Asymmetric ECC keypairs for Alice (sender) and Bob (receiver)
    alice_priv, alice_pub = samples / "alice_priv.pem", samples / "alice_pub.pem"
    bob_priv, bob_pub = samples / "bob_priv.pem", samples / "bob_pub.pem"
    generate_ecc_keypair(str(alice_priv), str(alice_pub))
    generate_ecc_keypair(str(bob_priv), str(bob_pub))

    # ECDH: Both derive the exact same shared AES-256 key without transmitting it
    alice_shared_aes = derive_shared_aes_key(str(alice_priv), str(bob_pub))
    bob_shared_aes = derive_shared_aes_key(str(bob_priv), str(alice_pub))
    assert alice_shared_aes == bob_shared_aes
    print(f"\n[3] ECDH Key Agreement Successful!")
    print(f"    Derived Shared AES-256 Key: {alice_shared_aes.hex()}")

    # 4. Alice signs the plaintext file (Authentication) & encrypts it (Confidentiality)
    signature = sign_file_ecdsa(str(secret_doc), str(alice_priv))
    encrypted_doc = samples / "incident_plan.enc"
    encrypt_file_aes(str(secret_doc), str(encrypted_doc), alice_shared_aes)
    print(f"\n[4] Alice Signed (ECDSA) & Encrypted (AES-256-GCM) -> {encrypted_doc.name}")

    # 5. Bob decrypts, checks ECDSA signature, and compares SHA-256 hash
    decrypted_doc = samples / "incident_plan_decrypted.txt"
    sha256_after = decrypt_file_aes(str(encrypted_doc), str(decrypted_doc), bob_shared_aes)
    sig_valid = verify_signature_ecdsa(str(decrypted_doc), signature, str(alice_pub))
    hashes_match = (sha256_before == sha256_after)

    print(f"\n[5] Bob Decrypted -> {decrypted_doc.name}")
    print(f"    ECDSA Sender Signature Valid: {sig_valid}")
    print(f"    SHA-256 Matches Original:     {hashes_match} (Zero tampering confirmed)")

    # 6. Tampering Simulation: Flip 1 byte in the encrypted file
    tampered_doc = samples / "incident_plan_tampered.enc"
    raw = bytearray(encrypted_doc.read_bytes())
    raw[-1] ^= 0xFF  # Corrupt last byte
    tampered_doc.write_bytes(bytes(raw))

    print("\n[6] Simulating Man-in-the-Middle Bit Flip on Encrypted File...")
    try:
        decrypt_file_aes(str(tampered_doc), str(samples / "should_fail.txt"), bob_shared_aes)
    except Exception:
        print("    [BLOCKED] AES-GCM authentication tag rejected tampered ciphertext!")

if __name__ == "__main__":
    run_demo()

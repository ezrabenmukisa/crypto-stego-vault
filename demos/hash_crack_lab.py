import os
import sys
import time

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from vault.auth_store import (
    hash_legacy_unsalted,
    hash_password_salted,
    verify_password_salted,
)

WORDLIST = [
    "123456",
    "password",
    "qwerty",
    "letmein",
    "admin123",
    "welcome1",
    "kampala2026",
    "cyberdefense",
    "dragon",
    "football",
]

def build_lookup_table(words: list[str], algorithm: str) -> dict[str, str]:
    """Simulates a precomputed lookup / rainbow table mapping hash -> plaintext."""
    return {hash_legacy_unsalted(word, algorithm): word for word in words}

def run_demo():
    print("=" * 65)
    print("  PASSWORD HASHING, CSPRNG SALTING & CRACKING SIMULATION")
    print("=" * 65)

    stolen_db = [
        {
            "user": "alice_legacy",
            "storage": "Unsalted MD5",
            "digest": hash_legacy_unsalted("kampala2026", "md5"),
        },
        {
            "user": "bob_legacy",
            "storage": "Unsalted SHA-1",
            "digest": hash_legacy_unsalted("cyberdefense", "sha1"),
        },
        {
            "user": "charlie_secure",
            "storage": "CSPRNG Salt + PBKDF2-SHA256",
            "record": hash_password_salted("kampala2026"),
        },
    ]

    print("\n[1] Building Attacker Precomputed Lookup Tables (MD5 & SHA-1)...")
    md5_table = build_lookup_table(WORDLIST, "md5")
    sha1_table = build_lookup_table(WORDLIST, "sha1")

    print("\n[2] Attempting Lookup Table & Dictionary Attack on Stolen Database:\n")
    for entry in stolen_db:
        user = entry["user"]
        storage = entry["storage"]
        start = time.perf_counter()

        if storage == "Unsalted MD5":
            cracked = md5_table.get(entry["digest"])
            elapsed = (time.perf_counter() - start) * 1000
            print(f"  [COMPROMISED] {user} ({storage})")
            print(f"      Hash: {entry['digest']}")
            print(f"      Cracked Password: '{cracked}' in {elapsed:.4f} ms via Lookup Table!\n")

        elif storage == "Unsalted SHA-1":
            cracked = sha1_table.get(entry["digest"])
            elapsed = (time.perf_counter() - start) * 1000
            print(f"  [COMPROMISED] {user} ({storage})")
            print(f"      Hash: {entry['digest']}")
            print(f"      Cracked Password: '{cracked}' in {elapsed:.4f} ms via Lookup Table!\n")

        else:
            rec = entry["record"]
            in_md5_table = rec["hash"] in md5_table
            found = None
            for guess in WORDLIST:
                if verify_password_salted(guess, rec):
                    found = guess
                    break
            elapsed = (time.perf_counter() - start) * 1000
            print(f"  [PROTECTED]   {user} ({storage})")
            print(f"      CSPRNG Salt: {rec['salt']}")
            print(f"      PBKDF2 Hash: {rec['hash'][:32]}...")
            print(f"      Precomputed Table Match: {in_md5_table} (Unique salt invalidates rainbow tables)")
            print(f"      10-word dictionary test took {elapsed:.2f} ms (~{elapsed/len(WORDLIST):.1f} ms per guess vs <0.001 ms for MD5)\n")

if __name__ == "__main__":
    run_demo()

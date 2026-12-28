import hashlib
import hmac
import secrets

def hash_legacy_unsalted(password: str, algorithm: str = "md5") -> str:
    """Insecure: Fast, unsalted hash vulnerable to rainbow/lookup tables."""
    algo = algorithm.lower()
    if algo == "md5":
        return hashlib.md5(password.encode("utf-8")).hexdigest()
    elif algo == "sha1":
        return hashlib.sha1(password.encode("utf-8")).hexdigest()
    elif algo == "sha256":
        return hashlib.sha256(password.encode("utf-8")).hexdigest()
    raise ValueError(f"Unsupported algorithm: {algorithm}")

def hash_password_salted(password: str, iterations: int = 600_000) -> dict:
    """
    Secure: Generates a cryptographically secure random salt (CSPRNG)
    and derives a slow PBKDF2-HMAC-SHA256 hash.
    """
    salt = secrets.token_bytes(16)  # 128-bit CSPRNG salt
    derived_key = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        iterations,
    )
    return {
        "algorithm": "pbkdf2_sha256",
        "iterations": iterations,
        "salt": salt.hex(),
        "hash": derived_key.hex(),
    }

def verify_password_salted(password: str, stored_record: dict) -> bool:
    """Verifies an inputted password against a stored CSPRNG salt and hash."""
    salt = bytes.fromhex(stored_record["salt"])
    expected_hash = bytes.fromhex(stored_record["hash"])
    iterations = stored_record["iterations"]

    candidate_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        iterations,
    )
    return hmac.compare_digest(candidate_hash, expected_hash)

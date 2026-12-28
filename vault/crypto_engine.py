import hashlib
import hmac
import secrets
from pathlib import Path
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# --- 1. FILE HASHING & HMAC (INTEGRITY + AUTHENTICITY) ---

def compute_file_hash(file_path: str, algorithm: str = "sha256") -> str:
    """Computes SHA-256 or SHA-512 hash of a file in chunks."""
    algo = algorithm.lower()
    if algo not in ("sha256", "sha512"):
        raise ValueError("Supported algorithms: sha256, sha512")

    hasher = hashlib.new(algo)
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            hasher.update(chunk)
    return hasher.hexdigest()

def verify_file_hash(file_path: str, expected_hash: str, algorithm: str = "sha256") -> bool:
    """Checks if a file's current hash matches the expected hash."""
    actual = compute_file_hash(file_path, algorithm)
    return hmac.compare_digest(actual, expected_hash.lower())

def compute_file_hmac(file_path: str, secret_key: bytes) -> str:
    """Computes HMAC-SHA256 using a shared secret key."""
    mac = hmac.new(secret_key, digestmod=hashlib.sha256)
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            mac.update(chunk)
    return mac.hexdigest()

def verify_file_hmac(file_path: str, secret_key: bytes, expected_hmac: str) -> bool:
    """Verifies HMAC-SHA256 in constant time."""
    actual = compute_file_hmac(file_path, secret_key)
    return hmac.compare_digest(actual, expected_hmac.lower())

# --- 2. SYMMETRIC ENCRYPTION (AES-256-GCM) ---

def generate_aes_key() -> bytes:
    """Generates a 256-bit (32-byte) AES key."""
    return AESGCM.generate_key(bit_length=256)

def encrypt_file_aes(input_path: str, output_path: str, aes_key: bytes) -> str:
    """
    Encrypts a file with AES-256-GCM.
    Prepends a random 12-byte nonce to the ciphertext.
    Returns the SHA-256 hash of the original plaintext file.
    """
    original_hash = compute_file_hash(input_path, "sha256")
    plaintext = Path(input_path).read_bytes()

    nonce = secrets.token_bytes(12)  # 96-bit GCM nonce
    aesgcm = AESGCM(aes_key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)

    Path(output_path).write_bytes(nonce + ciphertext)
    return original_hash

def decrypt_file_aes(encrypted_path: str, output_path: str, aes_key: bytes) -> str:
    """
    Decrypts an AES-256-GCM encrypted file and returns the SHA-256 hash
    of the decrypted file so the receiver can verify integrity.
    """
    data = Path(encrypted_path).read_bytes()
    nonce, ciphertext = data[:12], data[12:]

    aesgcm = AESGCM(aes_key)
    plaintext = aesgcm.decrypt(nonce, ciphertext, None)

    Path(output_path).write_bytes(plaintext)
    return compute_file_hash(output_path, "sha256")

# --- 3. ASYMMETRIC CRYPTOGRAPHY (ECC: ECDH KEY EXCHANGE & ECDSA SIGNING) ---

def generate_ecc_keypair(private_key_path: str, public_key_path: str) -> None:
    """Generates a SECP256R1 Elliptic Curve private/public key pair in PEM format."""
    private_key = ec.generate_private_key(ec.SECP256R1())
    public_key = private_key.public_key()

    Path(private_key_path).write_bytes(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    Path(public_key_path).write_bytes(
        public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )

def derive_shared_aes_key(my_private_key_path: str, peer_public_key_path: str) -> bytes:
    """Uses ECDH (Elliptic Curve Diffie-Hellman) + HKDF to derive a shared 256-bit AES key."""
    priv_key = serialization.load_pem_private_key(Path(my_private_key_path).read_bytes(), password=None)
    peer_pub_key = serialization.load_pem_public_key(Path(peer_public_key_path).read_bytes())

    shared_secret = priv_key.exchange(ec.ECDH(), peer_pub_key)
    derived_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"crypto-stego-vault-ecdh",
    ).derive(shared_secret)
    return derived_key

def sign_file_ecdsa(file_path: str, private_key_path: str) -> bytes:
    """Signs a file using the sender's ECC private key (Authentication + Integrity)."""
    priv_key = serialization.load_pem_private_key(Path(private_key_path).read_bytes(), password=None)
    data = Path(file_path).read_bytes()
    return priv_key.sign(data, ec.ECDSA(hashes.SHA256()))

def verify_signature_ecdsa(file_path: str, signature: bytes, public_key_path: str) -> bool:
    """Verifies an ECDSA signature using the sender's ECC public key."""
    pub_key = serialization.load_pem_public_key(Path(public_key_path).read_bytes())
    data = Path(file_path).read_bytes()
    try:
        pub_key.verify(signature, data, ec.ECDSA(hashes.SHA256()))
        return True
    except Exception:
        return False

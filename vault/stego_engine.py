import subprocess

def embed_steghide(cover_jpg: str, secret_file: str, stego_jpg: str, passphrase: str) -> None:
    """Embeds a secret file inside a JPEG image using Steghide."""
    subprocess.run(
        [
            "steghide", "embed",
            "-cf", cover_jpg,
            "-ef", secret_file,
            "-sf", stego_jpg,
            "-p", passphrase,
            "-f",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

def extract_steghide(stego_jpg: str, output_file: str, passphrase: str) -> None:
    """Extracts the embedded file from a Steghide JPEG image."""
    subprocess.run(
        [
            "steghide", "extract",
            "-sf", stego_jpg,
            "-xf", output_file,
            "-p", passphrase,
            "-f",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

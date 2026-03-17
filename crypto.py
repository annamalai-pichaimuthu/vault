import os
from fastapi import HTTPException
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from config import MASTER_KEY

aesgcm = AESGCM(MASTER_KEY)


def encrypt_data(data: bytes) -> tuple[bytes, bytes]:
    """Encrypt bytes using AES-256-GCM. Returns (nonce, ciphertext)."""
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, data, None)
    return nonce, ciphertext


def decrypt_data(nonce: bytes, ciphertext: bytes) -> bytes:
    """Decrypt AES-256-GCM ciphertext. Raises HTTP 500 on auth tag failure."""
    try:
        return aesgcm.decrypt(nonce, ciphertext, None)
    except Exception:
        raise HTTPException(status_code=500, detail="Decryption failed")
import sqlite3
from fastapi import HTTPException


# ---------------- SECRETS ----------------

def create_secret(db: sqlite3.Connection, secret_id: str, service_name: str, key: str, nonce: bytes, ciphertext: bytes):
    """Insert an encrypted secret into the secrets table."""
    try:
        db.execute(
            "INSERT INTO secrets (id, service_name, secret_key, nonce, ciphertext) VALUES (?, ?, ?, ?, ?)",
            (secret_id, service_name, key, nonce, ciphertext),
        )
        db.commit()
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="A secret with this ID already exists")
    except sqlite3.OperationalError as e:
        raise HTTPException(status_code=503, detail=f"Database unavailable: {e}")


def get_secret_by_id(db: sqlite3.Connection, secret_id: str) -> sqlite3.Row | None:
    """Fetch a secret row by ID. Returns None if not found."""
    try:
        return db.execute(
            "SELECT service_name, secret_key, nonce, ciphertext FROM secrets WHERE id=?",
            (secret_id,),
        ).fetchone()
    except sqlite3.OperationalError as e:
        raise HTTPException(status_code=503, detail=f"Database unavailable: {e}")


# ---------------- FILES ----------------

def create_file(db: sqlite3.Connection, file_id: str, service_name: str, filename: str, storage_path: str):
    """Insert or replace a file record in the files table."""
    try:
        db.execute(
            "INSERT OR REPLACE INTO files (id, service_name, original_filename, storage_path) VALUES (?, ?, ?, ?)",
            (file_id, service_name, filename, storage_path),
        )
        db.commit()
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="A file for this service already exists")
    except sqlite3.OperationalError as e:
        raise HTTPException(status_code=503, detail=f"Database unavailable: {e}")


def get_file_by_id(db: sqlite3.Connection, file_id: str) -> sqlite3.Row | None:
    """Fetch a file record by ID. Returns None if not found."""
    try:
        return db.execute(
            "SELECT original_filename, storage_path FROM files WHERE id=?",
            (file_id,),
        ).fetchone()
    except sqlite3.OperationalError as e:
        raise HTTPException(status_code=503, detail=f"Database unavailable: {e}")
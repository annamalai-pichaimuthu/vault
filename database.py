import sqlite3
from config import DB_FILE


def get_db():
    """FastAPI dependency that yields a SQLite connection and closes it after the request."""
    conn = sqlite3.connect(DB_FILE, timeout=30, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()


def init_db():
    """Create the secrets and files tables if they do not exist. Enables WAL mode."""
    with sqlite3.connect(DB_FILE) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS secrets (
                id TEXT PRIMARY KEY,
                service_name TEXT,
                secret_key TEXT,
                nonce BLOB,
                ciphertext BLOB
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS files (
                id TEXT PRIMARY KEY,
                service_name TEXT UNIQUE,
                original_filename TEXT,
                storage_path TEXT
            )
        """)
        conn.execute("PRAGMA journal_mode=WAL;")
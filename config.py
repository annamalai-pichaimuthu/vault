import os
from dotenv import load_dotenv

load_dotenv()

UPLOAD_DIR = "uploads"
DB_FILE = "vault.db"
MAX_FILE_SIZE = 500 * 1024 * 1024  # 500 MB
CHUNK_SIZE = 1024 * 1024  # 1 MB

VAULT_ALLOWED_ORIGINS = ["http://10.0.4.104:8889", "http://localhost:8889", "http://127.0.0.1:8889"]
API_KEY = os.getenv("VAULT_API_KEY", "static-test-key")

MASTER_KEY_HEX = os.getenv("VAULT_MASTER_KEY")
if not MASTER_KEY_HEX:
    raise RuntimeError("VAULT_MASTER_KEY not found in environment variables")

MASTER_KEY = bytes.fromhex(MASTER_KEY_HEX)
if len(MASTER_KEY) != 32:
    raise RuntimeError("VAULT_MASTER_KEY must be 32 bytes (64 hex characters)")

os.makedirs(UPLOAD_DIR, exist_ok=True)

import secrets
from pathlib import Path

# Generate 32 random bytes (256-bit key)
master_key = secrets.token_bytes(32)
vault_key = secrets.token_bytes(32)

# Convert to hex string for environment variable
master_key_hex = master_key.hex()
vault_key_hex = vault_key.hex()

# Path to your .env file (current directory)
env_file = Path(".env")

# Write or append the VAULT_MASTER_KEY
with env_file.open("a") as f:
    f.write(f"VAULT_MASTER_KEY={master_key_hex}\n")
    f.write(f"VAULT_API_KEY={vault_key_hex}\n")

print(f"VAULT_MASTER_KEY & VAULT_API_KEY written to {env_file.resolve()}")

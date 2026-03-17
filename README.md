# Vault Microservice

A FastAPI microservice for securely storing and retrieving passwords and files for other services in a distributed system.

---

## Requirements

- Python 3.11+
- pip

---

## Setup

### 1. Clone the repository

```bash
git clone <repo-url>
cd vault
```

### 2. Install dependencies

```bash
pip install fastapi uvicorn python-dotenv cryptography python-multipart
```

### 3. Configure environment variables

Create a `.env` file in the project root:

```env
VAULT_MASTER_KEY=<64-character hex string>   # 32-byte AES key
VAULT_API_KEY=<your-api-key>
```

To generate a secure master key:

```bash
python key.py #to generate VAULT_MASTER_KEY
```

### 4. Run the service

```bash
uvicorn main:app --host 0.0.0.0 --port 8000 --reload
```

The service will be available at `http://localhost:8000`.  
Interactive API docs: `http://localhost:8000/docs`

---

## Authentication

All requests must include the following header:

```
x-api-key: <your-api-key>
```

Requests from origins not in the allowed list will be rejected with `403 Forbidden`.

---

## API Endpoints

All error responses follow a consistent shape:

```json
{ "error": "<error_type>", "message": "<human readable detail>" }
```

Validation errors return an array of messages instead:

```json
{ "error": "validation_error", "messages": ["field: reason", ...] }
```

---

### POST `/vault/password` — Store a password

Encrypts and stores a password associated with a service and key name.

**Request body (JSON):**

```json
{
  "service_name": "billing-service",
  "key": "db_password",
  "password": "mysecretpassword"
}
```

**Field validation:**

| Field          | Rules                                                                 |
|----------------|-----------------------------------------------------------------------|
| `service_name` | 3–64 characters, letters / digits / hyphens / underscores only       |
| `key`          | 2–64 characters, letters / digits / hyphens / underscores only       |
| `password`     | 1–1024 characters, no leading or trailing whitespace                 |

**Response `201`:**

```json
{
  "id": "e3b0c442-98fc-1c14-9afb-f4c8996fb924"
}
```

**Error responses:**

| Status | `error`              | Cause                                     |
|--------|----------------------|-------------------------------------------|
| `422`  | `validation_error`   | Field failed length or character rules    |
| `409`  | `conflict`           | Internal ID collision (extremely rare)    |
| `503`  | `service_unavailable`| Database unavailable                      |

---

### GET `/vault/password/{id}` — Retrieve a password

Decrypts and returns the stored password for the given ID.

**Response `200`:**

```json
{
  "service_name": "billing-service",
  "key": "db_password",
  "password": "mysecretpassword"
}
```

**Error responses:**

| Status | `error`              | Cause                                         |
|--------|----------------------|-----------------------------------------------|
| `404`  | `not_found`          | No secret exists for this ID                  |
| `500`  | `internal_server_error` | Decryption failed or stored data is corrupt |
| `503`  | `service_unavailable`| Database unavailable                          |

---

### POST `/vault/file` — Upload an encrypted file

Encrypts and stores a file. Accepts `multipart/form-data`.

**Form fields:**

| Field          | Type   | Rules                                                          |
|----------------|--------|----------------------------------------------------------------|
| `service_name` | string | 3–64 characters, letters / digits / hyphens / underscores only |
| `file`         | file   | Must have a filename and an allowed extension (see below)      |

**Allowed file extensions:** `.pdf` `.txt` `.json` `.csv` `.xml` `.bin` `.key` `.pem` `.env`

**Size limit:** 500 MB. Requests with a `Content-Length` header exceeding this are rejected immediately before any bytes are read. Requests without `Content-Length` are checked during streaming.

**Response `201`:**

```json
{
  "id": "a1b2c3d4-...",
  "filename": "credentials.json"
}
```

**Error responses:**

| Status | `error`              | Cause                                                          |
|--------|----------------------|----------------------------------------------------------------|
| `422`  | `validation_error`   | Missing filename, disallowed extension, or field rule violation |
| `413`  | `payload_too_large`  | File exceeds 500 MB                                            |
| `500`  | `internal_server_error` | Disk write failure (partial file is cleaned up)             |
| `503`  | `service_unavailable`| Database unavailable (uploaded file is cleaned up)            |

---

### GET `/vault/file/{id}` — Download a decrypted file

Decrypts and streams the file back to the caller.

**Response `200`:** Binary file stream with header:
```
Content-Disposition: attachment; filename="<original filename>"
```

Note: the HTTP status is sent before streaming begins. If the storage file is corrupt or unreadable mid-stream, the connection will be aborted. A `500` is returned before streaming starts if the storage file is missing entirely.

**Error responses:**

| Status | `error`              | Cause                                              |
|--------|----------------------|----------------------------------------------------|
| `404`  | `not_found`          | No file record exists for this ID                  |
| `500`  | `internal_server_error` | Storage file missing or corrupt                 |
| `503`  | `service_unavailable`| Database unavailable                               |

---

## Encryption

Both passwords and files are encrypted using **AES-256-GCM** (Advanced Encryption Standard, 256-bit key, Galois/Counter Mode) via the Python `cryptography` library. The same algorithm is used for both, but applied differently based on the nature of the data.

---

### Why AES-256-GCM over plain AES (AES-CBC / AES-ECB)

"AES encryption" alone is incomplete — AES is a block cipher, meaning it only defines how to encrypt a single fixed-size block (16 bytes). A mode of operation is required to handle arbitrary-length data. Common modes like AES-CBC and AES-ECB have well-documented weaknesses:

| Mode | Problem |
|------|---------|
| **AES-ECB** | Identical plaintext blocks produce identical ciphertext blocks — patterns in the data leak through. Considered cryptographically broken for general use. |
| **AES-CBC** | Provides confidentiality but **no integrity** — an attacker can flip bits in the ciphertext and corrupt the decrypted output without detection (padding oracle attacks). Requires a separate HMAC to be safe. |
| **AES-GCM** | Provides both confidentiality and built-in integrity verification via an authentication tag. If the ciphertext is tampered with in any way, decryption fails immediately. No separate MAC needed. |

AES-256-GCM is **authenticated encryption** — it is the mode used in TLS 1.3 and is the current industry standard for symmetric encryption precisely because it solves both problems in one primitive.

---

### Password Encryption — Single-shot

Passwords are short, fixed-size values. They are encrypted in a single operation:

```
plaintext password (string)
  → UTF-8 encoded to bytes
  → AES-256-GCM encrypt with a random 12-byte nonce
  → produces: ciphertext + 16-byte auth tag (appended automatically)

stored in SQLite:
  nonce      BLOB   (12 bytes)
  ciphertext BLOB   (len(password) + 16 bytes)
```

On retrieval, the nonce and ciphertext are read from the database and decrypted. If either has been tampered with, the auth tag verification fails and a `500` is returned.

A fresh nonce is generated for every password stored — two identical passwords will produce completely different ciphertexts.

---

### File Encryption — Chunked

Files can be up to 500 MB. Encrypting the entire file in one shot would require loading it fully into memory twice — once to read, once to hold the ciphertext. Instead, files are encrypted in **1 MB chunks**, each with its own independent nonce:

```
file stream
  → read in 1 MB chunks
  → each chunk: AES-256-GCM encrypt with a unique random 12-byte nonce
  → written to disk as a sequence of frames:

  [ nonce (12B) ][ ciphertext length (4B) ][ ciphertext (chunk + 16B tag) ]
  [ nonce (12B) ][ ciphertext length (4B) ][ ciphertext (chunk + 16B tag) ]
  ...
```

The `ciphertext length` field is stored as a big-endian 4-byte unsigned integer because AES-GCM appends a 16-byte authentication tag to each chunk, making the ciphertext length `chunk_size + 16` — the reader needs this to know exactly how many bytes to read per frame.

On download, each frame is read sequentially, decrypted, and the plaintext is yielded directly into the HTTP response stream — memory usage stays flat at ~1 MB regardless of file size.

| | Password | File |
|---|---|---|
| **Algorithm** | AES-256-GCM | AES-256-GCM |
| **Nonce** | 1 per password | 1 per chunk |
| **Operation** | Single-shot | Chunked (1 MB frames) |
| **Storage** | SQLite (nonce + ciphertext) | Filesystem (.vault file) |
| **Memory usage** | Constant (tiny) | Constant (~1 MB) |
| **Integrity check** | Per password | Per chunk |

---

### Key Management

A single `VAULT_MASTER_KEY` (32-byte key supplied as a 64-character hex string via environment variable) is used for all encryption and decryption. The key is never written to disk. Rotating the key requires re-encrypting all stored passwords and files.

---

## Project Structure

```
vault/
├── main.py           # App entry, middleware, router registration
├── config.py         # Environment variables and constants
├── crypto.py         # AES-256-GCM encrypt/decrypt helpers
├── database.py       # SQLite initialization and get_db dependency
├── crud.py           # All database query functions
├── models.py         # Pydantic request/response models
└── routers/
    ├── secrets.py    # Password vault endpoints
    └── files.py      # File vault endpoints
```

---

## Error Reference

| Status | `error`                 | Meaning                                                |
|--------|-------------------------|--------------------------------------------------------|
| `401`  | `unauthorized`          | Missing or invalid `x-api-key` header                  |
| `403`  | `forbidden`             | Request origin not in the allowed list                 |
| `404`  | `not_found`             | Secret or file not found for the given ID              |
| `409`  | `conflict`              | Duplicate resource (internal ID collision)             |
| `413`  | `payload_too_large`     | File exceeds the 500 MB size limit                     |
| `422`  | `validation_error`      | Request field failed validation — see `messages` array |
| `500`  | `internal_server_error` | Decryption failure, corrupt storage, or disk error     |
| `503`  | `service_unavailable`   | Database unavailable or timed out                      |

## Test the intergrity and load of the application

Simulates 100 microservices concurrently hammering the vault with:
  - Password store + retrieve (with decryption integrity check)
  - File upload + download (with byte-level integrity check)

Usage:
    python load_test.py                         # default: 100 services, base URL from env
    python load_test.py --services 50           # custom service count
    python load_test.py --url http://localhost:8000 --api-key mykey
    python load_test.py --no-files              # skip file tests (faster)
import uuid
from fastapi import APIRouter, Depends, HTTPException

from database import get_db
from crypto import encrypt_data, decrypt_data
from models import PasswordCreate, PasswordResponse
import crud

router = APIRouter(prefix="/vault/password", tags=["secrets"])


@router.post("", status_code=201)
async def store_secret(secret: PasswordCreate, db=Depends(get_db)):
    """Encrypt and store a password. Returns the generated secret ID."""
    secret_id = str(uuid.uuid4())
    nonce, ciphertext = encrypt_data(secret.password.encode())
    crud.create_secret(db, secret_id, secret.service_name, secret.key, nonce, ciphertext)
    return {"id": secret_id}


@router.get("/{id}", response_model=PasswordResponse)
async def get_secret(id: str, db=Depends(get_db)):
    """Retrieve and decrypt a stored password by ID."""
    row = crud.get_secret_by_id(db, id)
    if not row:
        raise HTTPException(status_code=404, detail="Secret not found")

    try:
        decrypted_password = decrypt_data(row["nonce"], row["ciphertext"]).decode("utf-8")
    except UnicodeDecodeError:
        raise HTTPException(status_code=500, detail="Stored secret is corrupt and cannot be decoded")

    return {"service_name": row["service_name"], "key": row["secret_key"], "password": decrypted_password}
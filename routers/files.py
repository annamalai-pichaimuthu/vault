import os
import uuid
import struct
from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import StreamingResponse

from config import UPLOAD_DIR, MAX_FILE_SIZE, CHUNK_SIZE
from crypto import aesgcm
from database import get_db
import crud

router = APIRouter(prefix="/vault/file", tags=["files"])

_ALLOWED_EXTENSIONS = {".pdf", ".txt", ".json", ".csv", ".xml", ".bin", ".key", ".pem", ".env"}
_MAX_SIZE_MB = MAX_FILE_SIZE // (1024 * 1024)


@router.post("", status_code=201)
async def upload_file(
    request: Request,
    service_name: str = Form(..., min_length=3, max_length=64),
    file: UploadFile = File(...),
    db=Depends(get_db),
):
    """
    Encrypt and store an uploaded file in 1 MB chunks.
    Validates extension and size before writing. Cleans up partial files on failure.
    """
    if not file.filename:
        raise HTTPException(status_code=422, detail="filename is required")

    ext = os.path.splitext(file.filename)[-1].lower()
    if ext not in _ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=422,
            detail=f"File type '{ext}' not allowed. Permitted: {sorted(_ALLOWED_EXTENSIONS)}",
        )

    # early rejection via Content-Length before reading a single byte
    content_length = request.headers.get("content-length")
    if content_length and int(content_length) > MAX_FILE_SIZE:
        raise HTTPException(status_code=413, detail=f"File exceeds maximum allowed size of {_MAX_SIZE_MB} MB")

    file_id = str(uuid.uuid4())
    file_path = os.path.join(UPLOAD_DIR, f"{file_id}.vault")
    total_size = 0

    try:
        with open(file_path, "wb") as f:
            while True:
                chunk = await file.read(CHUNK_SIZE)
                if not chunk:
                    break
                total_size += len(chunk)
                if total_size > MAX_FILE_SIZE:
                    raise HTTPException(status_code=413, detail=f"File exceeds maximum allowed size of {_MAX_SIZE_MB} MB")
                nonce = os.urandom(12)
                ciphertext = aesgcm.encrypt(nonce, chunk, None)
                f.write(nonce)
                f.write(struct.pack(">I", len(ciphertext)))
                f.write(ciphertext)
    except HTTPException:
        _cleanup(file_path)
        raise
    except OSError as e:
        _cleanup(file_path)
        raise HTTPException(status_code=500, detail=f"Failed to write file to storage: {e}")

    # if DB write fails after a successful upload, clean up the orphaned .vault file
    try:
        crud.create_file(db, file_id, service_name, file.filename, file_path)
    except HTTPException:
        _cleanup(file_path)
        raise

    return {"id": file_id, "filename": file.filename}


@router.get("/{id}")
async def download_file(id: str, db=Depends(get_db)):
    """Retrieve, decrypt, and stream a stored file by ID."""
    row = crud.get_file_by_id(db, id)
    if not row:
        raise HTTPException(status_code=404, detail="File not found")

    storage_path = row["storage_path"]
    if not os.path.exists(storage_path):
        raise HTTPException(status_code=500, detail="File record exists but storage file is missing")

    def file_iterator(path):
        """Yield decrypted plaintext chunks from a .vault file."""
        try:
            with open(path, "rb") as f:
                while True:
                    nonce = f.read(12)
                    if not nonce:
                        break
                    length_bytes = f.read(4)
                    if not length_bytes:
                        raise OSError("Unexpected end of file — storage may be corrupt")
                    length = struct.unpack(">I", length_bytes)[0]
                    ciphertext = f.read(length)
                    if len(ciphertext) != length:
                        raise OSError("Incomplete chunk read — storage may be corrupt")
                    yield aesgcm.decrypt(nonce, ciphertext, None)
        except OSError as e:
            raise RuntimeError(f"File read error: {e}")

    return StreamingResponse(
        file_iterator(storage_path),
        media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{row["original_filename"]}"'},
    )


def _cleanup(path: str):
    """Remove a file from disk if it exists. Used to clean up failed uploads."""
    if os.path.exists(path):
        os.remove(path)
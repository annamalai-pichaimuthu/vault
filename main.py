from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.exceptions import RequestValidationError
from starlette.exceptions import HTTPException as StarletteHTTPException

from config import API_KEY, VAULT_ALLOWED_ORIGINS, DISABLE_AUTH
from database import init_db
from routers import secrets, files

app = FastAPI(title="Vault Manager")


# ---------------- STARTUP ----------------
@app.on_event("startup")
def on_startup():
    """Initialise the database on application startup."""
    init_db()


# ---------------- EXCEPTION HANDLERS ----------------
@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    """Flatten Pydantic validation errors into a consistent {error, messages} response."""
    messages = [
        f"{' -> '.join(str(loc) for loc in e['loc'] if loc != 'body')}: {e['msg']}"
        for e in exc.errors()
    ]
    return JSONResponse(
        status_code=422,
        content={"error": "validation_error", "messages": messages},
    )


@app.exception_handler(StarletteHTTPException)
async def http_exception_handler(request: Request, exc: StarletteHTTPException):
    """Normalise all HTTP exceptions into a consistent {error, message} response."""
    return JSONResponse(
        status_code=exc.status_code,
        content={"error": _status_label(exc.status_code), "message": exc.detail},
    )


def _status_label(status_code: int) -> str:
    """Map an HTTP status code to a snake_case error type string."""
    return {
        400: "bad_request",
        401: "unauthorized",
        403: "forbidden",
        404: "not_found",
        413: "payload_too_large",
        422: "validation_error",
        500: "internal_server_error",
    }.get(status_code, "error")


# ---------------- MIDDLEWARE ----------------
@app.middleware("http")
async def auth_middleware(request: Request, call_next):
    """Reject requests with an invalid origin or missing/wrong API key."""
    if request.url.path in ["/docs", "/redoc", "/openapi.json"]:
        return await call_next(request)

    origin = request.headers.get("origin")
    if VAULT_ALLOWED_ORIGINS and origin and origin not in VAULT_ALLOWED_ORIGINS:
        return JSONResponse(status_code=403, content={"error": "forbidden", "message": "Invalid origin"})

    if request.headers.get("x-api-key") != API_KEY and not DISABLE_AUTH:
        return JSONResponse(status_code=401, content={"error": "unauthorized", "message": "Invalid API key"})

    return await call_next(request)


# ---------------- ROUTERS ----------------
app.include_router(secrets.router)
app.include_router(files.router)
import re
from pydantic import BaseModel, Field, field_validator


# service names and keys: letters, digits, hyphens, underscores only
# e.g. "billing-service", "db_password"
_SAFE_NAME = re.compile(r"^[a-zA-Z0-9_-]+$")


class PasswordCreate(BaseModel):
    service_name: str = Field(..., min_length=3, max_length=64)
    key:          str = Field(..., min_length=2, max_length=64)
    password:     str = Field(..., min_length=1, max_length=1024)

    @field_validator("service_name", "key")
    @classmethod
    def alphanumeric_with_separators(cls, v: str, info) -> str:
        if not _SAFE_NAME.match(v):
            raise ValueError(
                f"{info.field_name} may only contain letters, digits, hyphens, and underscores"
            )
        return v

    @field_validator("service_name", "key", "password")
    @classmethod
    def no_surrounding_whitespace(cls, v: str, info) -> str:
        if v != v.strip():
            raise ValueError(f"{info.field_name} must not have leading or trailing whitespace")
        return v


class PasswordResponse(BaseModel):
    service_name: str
    key:          str
    password:     str
from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.services import validate_email


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: str = Field(min_length=1, max_length=254)
    password: str = Field(min_length=1)

    @field_validator("email")
    @classmethod
    def validate_email_format(cls, value: str) -> str:
        if not validate_email(value):
            raise ValueError("invalid email address")
        return value


class SettingsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    app_name: str = Field(min_length=1, max_length=120)
    autonomy_level: str = Field(min_length=1, max_length=3)
    guardrails: str = Field(min_length=1, max_length=20)

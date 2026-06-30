"""
Application Settings
====================
Centralized configuration via Pydantic Settings.

Values are read from environment variables first, falling back to the
``.env`` file, and finally to the defaults defined here.

Design decision: ``cors_origins`` accepts both a Python list and a
comma-separated string (from env vars) thanks to the custom validator.
This means ``CORS_ORIGINS=http://localhost:5173,http://localhost:80``
works out of the box in ``.env`` files and Docker compose environments.
"""

from __future__ import annotations

from pydantic import field_validator
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    """App-wide configuration, loaded from env vars / .env file."""

    # ── General ──
    app_name: str = "Security Log Analyzer"
    app_env: str = "development"
    debug: bool = True

    # ── Server ──
    host: str = "0.0.0.0"
    port: int = 8000

    # ── CORS ──
    cors_origins: list[str] = [
        "http://localhost:5173",
        "http://localhost:80",
        "http://localhost",
    ]

    # ── Upload limits ──
    max_upload_size_mb: int = 50

    @field_validator("cors_origins", mode="before")
    @classmethod
    def parse_cors_origins(cls, v: str | list[str]) -> list[str]:
        """Accept comma-separated string from env vars."""
        if isinstance(v, str):
            return [origin.strip() for origin in v.split(",") if origin.strip()]
        return v

    model_config = {
        "env_file": ".env",
        "env_file_encoding": "utf-8",
        "extra": "ignore",
    }


# Singleton — imported everywhere as `from app.config import settings`
settings = Settings()

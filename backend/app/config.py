# ============================================
# MalRes - Application Configuration
# Centralized settings management via environment variables
# ============================================

import os
from pathlib import Path
from pydantic_settings import BaseSettings
from pydantic import field_validator
from typing import Optional


class Settings(BaseSettings):
    """
    Application settings loaded from environment variables.
    Defaults are suitable for development; override via .env for production.
    """

    # --- Project Info ---
    APP_NAME: str = "MalRes"
    APP_VERSION: str = "1.0.0"
    APP_DESCRIPTION: str = "Malware Research System - Professional Malware Analysis Platform"

    # --- Server ---
    HOST: str = "0.0.0.0"
    PORT: int = 8000
    DEBUG: bool = False

    # --- File Upload ---
    MAX_FILE_SIZE_MB: int = 100
    UPLOAD_DIR: str = "./uploads"
    AUTO_DELETE_FILES: bool = True

    # --- Database ---
    DB_PATH: str = "./data/malres.db"

    # --- YARA ---
    YARA_RULES_DIR: str = "./yara_rules"

    # --- VirusTotal ---
    VT_API_KEY: Optional[str] = None

    # --- Logging ---
    LOG_LEVEL: str = "INFO"
    LOG_DIR: str = "./logs"

    # --- Security ---
    MAX_CONCURRENT_ANALYSES: int = 5

    @property
    def max_file_size_bytes(self) -> int:
        """Convert MB to bytes for file size validation."""
        return self.MAX_FILE_SIZE_MB * 1024 * 1024

    @property
    def database_url(self) -> str:
        """SQLAlchemy async database URL."""
        return f"sqlite+aiosqlite:///{self.DB_PATH}"

    @field_validator("LOG_LEVEL")
    @classmethod
    def validate_log_level(cls, v: str) -> str:
        """Ensure log level is valid."""
        valid_levels = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}
        upper = v.upper()
        if upper not in valid_levels:
            raise ValueError(f"Invalid log level: {v}. Must be one of {valid_levels}")
        return upper

    def ensure_directories(self) -> None:
        """Create required directories if they don't exist."""
        dirs = [self.UPLOAD_DIR, self.LOG_DIR, os.path.dirname(self.DB_PATH)]
        for dir_path in dirs:
            if dir_path:
                Path(dir_path).mkdir(parents=True, exist_ok=True)

    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"
        case_sensitive = True


# Global settings singleton
settings = Settings()

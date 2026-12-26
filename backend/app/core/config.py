from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    PROJECT_NAME: str = "AgentTrace"
    PROJECT_VERSION: str = "0.1.0"
    ENVIRONMENT: str = "development"
    DEBUG: bool = True

    # JWT Security Configuration
    JWT_SECRET_KEY: str = Field(min_length=32)
    JWT_ALGORITHM: str = "HS256"
    JWT_ACCESS_TOKEN_EXPIRE_MINUTES: int = Field(default=15, gt=0)
    HUMAN_APPROVAL_TOKEN: str = Field(min_length=32)
    AGENTTRACE_MONITORING_TOKEN: str | None = Field(
        default=None, min_length=32
    )
    AGENTTRACE_GATEWAY_MODE: Literal["B0", "B1", "B2", "B3"] = "B0"
    AGENTTRACE_GATEWAY_ABLATION: Literal[
        "none", "without_attenuation", "without_compiler"
    ] = "none"
    OPA_URL: str = "http://127.0.0.1:8181"
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore"
    )


settings = Settings()

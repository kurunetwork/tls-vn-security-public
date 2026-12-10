from pydantic_settings import BaseSettings, SettingsConfigDict
from pydantic import Field
from typing import Literal


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")
    database_url: str = "postgresql+psycopg://tls:tls@localhost:5432/tls_vn"
    scan_mode: Literal["demo", "live"] = "demo"
    max_queued_jobs: int = Field(default=1000, ge=1)
    api_token: str = ""
    worker_poll_seconds: float = Field(default=2, ge=0.1, le=60)
    job_lease_seconds: int = Field(default=180, ge=150)

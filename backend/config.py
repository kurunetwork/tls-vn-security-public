from pydantic_settings import BaseSettings, SettingsConfigDict
from pydantic import Field
from typing import Literal


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")
    database_url: str = "postgresql+psycopg://tls:tls@localhost:5432/tls_vn"
    scan_mode: Literal["demo", "live"] = "demo"
    max_queued_jobs: int = Field(default=1000, ge=1)
    api_token: str = ""
    live_allowed_domains: str = ""  # comma-separated; empty = no restriction
    worker_poll_seconds: float = Field(default=2, ge=0.1, le=60)
    job_lease_seconds: int = Field(default=180, ge=150)


def live_allowed(host, allowed):
    """An entry allows itself and its subdomains; an unset (blank) setting allows every host."""
    from backend.schemas import normalize_domain  # same IDN/punycode form the API stores

    if not allowed.strip():
        return True
    entries = []
    for entry in allowed.split(","):
        try:
            entries.append(normalize_domain(entry))
        except ValueError:
            pass  # blank or invalid entries allow nothing; a list of only those blocks every host
    host = host.lower().rstrip(".")
    return any(host == entry or host.endswith("." + entry) for entry in entries)

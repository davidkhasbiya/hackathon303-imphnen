"""Load local configuration without printing secret values."""
from dataclasses import dataclass
import os
from pathlib import Path

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parents[1]
load_dotenv(PROJECT_ROOT / ".env")


@dataclass(frozen=True)
class Settings:
    netlas_api_key: str | None
    virustotal_api_key: str | None
    netra_api_key: str | None
    netra_base_url: str
    netra_model: str
    database_path: Path


def get_settings() -> Settings:
    database_path = Path(
        os.getenv("OSINT_DATABASE_PATH", "data/osint.db")
    )

    # Relative paths are resolved from the project root.
    if not database_path.is_absolute():
        database_path = PROJECT_ROOT / database_path

    return Settings(
        netlas_api_key=os.getenv("NETLAS_API_KEY") or None,
        virustotal_api_key=os.getenv("VT_API_KEY") or None,
        netra_api_key=os.getenv("NETRA_API_KEY") or None,
        netra_base_url=os.getenv(
            "NETRA_BASE_URL",
            "https://api.netraruntime.com/v1",
        ).rstrip("/"),
        netra_model=os.getenv(
            "NETRA_MODEL",
            "deepseek/deepseek-v4.1-flash:uncensored",
        ),
        database_path=database_path,
    )

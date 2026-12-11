import os
import sys

import pytest
from fastapi.testclient import TestClient

from backend.config import Settings
from backend.database import make_engine
from backend.main import create_app
from backend.models import Base



@pytest.fixture(autouse=True)
def restore_main_module():
    # Streamlit AppTest swaps sys.modules["__main__"]; spawn-based worker processes would then import the app script.
    main = sys.modules["__main__"]
    yield
    sys.modules["__main__"] = main


@pytest.fixture(autouse=True)
def test_settings(monkeypatch):
    # A developer's .env may say SCAN_MODE=live; tests must never depend on it or touch the network.
    monkeypatch.setenv("SCAN_MODE", "demo")
    monkeypatch.setenv("API_TOKEN", "")


@pytest.fixture
def database_url(tmp_path):
    # TEST_DATABASE_URL must point to an isolated, disposable test database.
    url = os.environ.get("TEST_DATABASE_URL", f"sqlite:///{tmp_path / 'test.db'}")
    engine = make_engine(url)
    Base.metadata.create_all(engine)
    yield url
    Base.metadata.drop_all(engine)
    engine.dispose()


@pytest.fixture
def client(database_url):
    with TestClient(create_app(Settings(database_url=database_url))) as client:
        yield client

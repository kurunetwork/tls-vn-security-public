from pathlib import Path

import yaml


def test_compose_contract():
    config = yaml.safe_load(Path("compose.yaml").read_text())
    services = config["services"]
    assert set(services) == {"db", "migrate", "api", "worker", "dashboard"}
    assert services["db"]["volumes"] == ["postgres_data:/var/lib/postgresql"]
    assert services["api"]["depends_on"]["migrate"]["condition"] == "service_completed_successfully"
    assert services["worker"]["depends_on"]["api"]["condition"] == "service_healthy"
    assert services["dashboard"]["environment"]["API_URL"] == "http://api:8000"
    assert all(port.startswith("127.0.0.1:") for name in ("api", "dashboard") for port in services[name]["ports"])
    assert "ports" not in services["db"]

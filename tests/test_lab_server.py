import os
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
BINARIES = {
    "apache": os.environ.get("LAB_HTTPD", "C:/xampp/apache/bin/httpd.exe"),
    "nginx": os.environ.get("LAB_NGINX", str(ROOT / ".tmp" / "tools" / "nginx-1.30.8" / "nginx.exe")),
}


@pytest.mark.parametrize("server", sorted(BINARIES))
def test_recommended_config_passes_every_rule(server, monkeypatch):
    if os.environ.get("RUN_SERVER_LAB") != "1" or not Path(BINARIES[server]).is_file():
        pytest.skip(f"set RUN_SERVER_LAB=1 with a local {server} binary to run")
    from scanner import native
    from scripts import lab_server

    # The script widens the scanner guard to loopback and trusts its lab CA for its own
    # process; restore both after the test.
    monkeypatch.setattr(native, "public_ip", native.public_ip)
    monkeypatch.setattr(native, "resolve_public", native.resolve_public)
    monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    before, after = lab_server.main(["--server", server, f"--{'httpd' if server == 'apache' else 'nginx'}",
                                     BINARIES[server]])
    for rule in ("BSI-NO-TLS10", "BSI-NO-TLS11", "NIST-TLS13-SUPPORTED", "rfc6797.hsts", "NIST-OCSP-STAPLING"):
        assert before[rule] == "fail" and after[rule] == "pass", rule
    assert not [rule for rule, status in after.items() if status == "fail"]
    assert after["project.certificate_trust"] == "pass"
    assert "SSL_CERT_FILE" not in os.environ

import csv
import io
import json
from types import SimpleNamespace
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient

from backend.config import Settings
from backend.main import create_app
from backend.worker import process_one
from scanner import demo
from scripts import compare_ssllabs as compare


@pytest.fixture
def reports():
    # Synthetic SSL Labs-shaped fixture and a synthetic local job report.
    local = {"domain": {"name": "EXAMPLE.VN."}, "results": [{
        "endpoint": {"ip": "192.0.2.12", "port": 443},
        "parameters": {"mode": "live"},
        "normalized": {
            "supported_versions": {"TLSv1": True, "TLSv1.1": False, "TLSv1.2": True, "TLSv1.3": False},
            "negotiated_version": "TLSv1.2",
            "negotiated_cipher_id": 49199,
            "http": {"hsts": ["max-age=31536000"]},
            "observation_fields": {
                "accepts_ssl": True, "accepts_3des": True, "accepts_null_or_anon": True,
                "supports_p256_or_p384": True, "certificate_key_algorithm": "ECDSA", "certificate_key_bits": 256,
                "ocsp_stapled": True, "secure_renegotiation": True, "client_renegotiation_accepted": True,
                "compression_method": 1, "heartbeat": False, "fallback_scsv_rejected": True,
            },
        },
    }]}
    labs = {"host": "example.vn", "status": "READY", "certs": [
        {"id": "intermediate", "keyAlg": "RSA", "keySize": 2048},
        {"id": "leaf", "keyAlg": "EC", "keySize": 256},
    ], "endpoints": [{"ipAddress": "192.0.2.12", "statusMessage": "Ready", "details": {
        "protocols": [{"name": "SSL", "version": "3.0"}, {"name": "TLS", "version": "1.0"},
                      {"name": "TLS", "version": "1.2"}],
        "suites": [{"protocol": 771, "list": [
            {"id": 49199, "name": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"},
            {"id": 10, "name": "TLS_RSA_WITH_3DES_EDE_CBC_SHA"},
            {"id": 24, "name": "TLS_DH_anon_WITH_RC4_128_MD5"},
        ]}],
        "namedGroups": {"list": [{"id": 23, "name": "secp256r1"}]},
        "certChains": [{"certIds": ["leaf", "intermediate"]}],
        "hstsPolicy": {"status": "present"}, "ocspStapling": True, "renegSupport": 6,
        "compressionMethods": 1, "heartbeat": False, "fallbackScsv": True,
    }}]}
    return local, labs


def observations(reports):
    local, labs = reports
    return {check: (ours, theirs, verdict) for check, ours, theirs, verdict in
            compare.observations(local["results"][0], labs, labs["endpoints"][0])}


def test_all_seventeen_checks_agree(reports):
    values = observations(reports)
    assert len(values) == 17
    assert {value[2] for value in values.values()} == {"agree"}
    assert values["negotiated_cipher_listed"] == (49199, [10, 24, 49199], "agree")
    assert values["cert_key"] == (("ECDSA", 256), ("ECDSA", 256), "agree")


def test_cipher_id_must_be_listed_for_negotiated_protocol_and_des_counts(reports):
    _, labs = reports
    suites = labs["endpoints"][0]["details"]["suites"]
    suites[0]["list"] = [{"id": 9, "name": "TLS_RSA_WITH_DES_CBC_SHA"},
                         {"id": 1, "name": "TLS_RSA_WITH_NULL_MD5"}]
    suites.append({"protocol": 772, "list": [{"id": 49199, "name": "synthetic"}]})
    values = observations(reports)
    assert values["negotiated_cipher_listed"] == (49199, [1, 9], "disagree")
    assert values["accepts_3des"] == values["accepts_null_or_anon"] == (True, True, "agree")


def test_missing_fields_are_not_comparable(reports):
    local, labs = reports
    normalized = local["results"][0]["normalized"]
    normalized["supported_versions"].update(TLSv1=None, **{"TLSv1.1": 0})
    normalized["http"] = None
    details = labs["endpoints"][0]["details"]
    del details["ocspStapling"], details["namedGroups"]
    del details["suites"][0]["list"][0]["id"]
    values = observations(reports)
    for name in ("tls10_supported", "tls11_supported", "hsts_present", "ocsp_stapling",
                 "supports_p256_or_p384", "negotiated_cipher_listed"):
        assert values[name][2] == "not_comparable"
    details.clear()
    assert {state for _, _, state in observations(reports).values()} == {"not_comparable"}


@pytest.mark.parametrize(("mask", "secure", "client"), [(0, False, False), (1, False, True),
                                                          (2, True, False), (4, False, True), (8, False, False)])
def test_bit_masks_and_legacy_certificate(reports, mask, secure, client):
    local, labs = reports
    fields = local["results"][0]["normalized"]["observation_fields"]
    fields.update(secure_renegotiation=secure, client_renegotiation_accepted=client, compression_method=0,
                  certificate_key_algorithm="RSA", certificate_key_bits=2048)
    details = labs["endpoints"][0]["details"]
    details.update(renegSupport=mask, compressionMethods=2, cert={"keyAlg": "RSA", "keySize": 2048})
    del labs["certs"]
    values = observations(reports)
    assert values["secure_renegotiation"] == (secure, secure, "agree")
    assert values["client_renegotiation"] == (client, client, "agree")
    assert values["compression"] == (False, False, "agree")
    assert values["cert_key"] == (("RSA", 2048), ("RSA", 2048), "agree")


def test_match_ipv6_and_prefer_exact_ip_over_first_ready(reports):
    local, labs = reports
    local["results"][0]["endpoint"]["ip"] = "2001:db8:0:0::12"
    labs["endpoints"][0]["ipAddress"] = "2001:db8::12"
    labs["endpoints"].insert(0, {"ipAddress": "192.0.2.1", "status": "Ready"})
    rows, _ = compare.compare_reports([("local", local)], [("labs", labs)], [])
    assert rows[0][:4] == ("example.vn", "2001:db8::12", "2001:db8::12", True)


def read_csv(path):
    with path.open(encoding="utf-8-sig", newline="") as stream:
        return list(csv.DictReader(stream))


def save_json(path, value):
    path.write_text(json.dumps(value), encoding="utf-8")


def test_compare_cli_outputs_ip_mismatch_skips_and_summary(reports, tmp_path):
    local, labs = reports
    local["domain"]["name"] = labs["host"] = "=example.vn"
    live = local["results"][0]
    local["results"].extend([{**live, "parameters": {"mode": mode}} for mode in ("demo", "baseline")])
    ready = labs["endpoints"][0]
    ready["ipAddress"] = "192.0.2.13"
    ready["details"]["heartbeat"] = True
    del ready["details"]["fallbackScsv"]
    labs["endpoints"].insert(0, {"ipAddress": "192.0.2.1", "status": "Error"})
    ours_dir, labs_dir, out = [tmp_path / name for name in ("ours", "labs", "out")]
    ours_dir.mkdir()
    labs_dir.mkdir()
    save_json(ours_dir / "local.json", local)
    save_json(labs_dir / "labs.json", labs)
    (ours_dir / "malformed.json").write_text("{", encoding="utf-8")
    assert compare.main(["compare", "--ours-dir", str(ours_dir), "--ssllabs-dir", str(labs_dir),
                         "--out", str(out)]) == 0
    assert (out / "comparisons.csv").read_bytes().startswith(b"\xef\xbb\xbf")
    rows = read_csv(out / "comparisons.csv")
    assert len(rows) == 17
    assert {row["host"] for row in rows} == {"'=example.vn"}
    assert {row["ssllabs_ip"] for row in rows} == {"192.0.2.13"}
    assert {row["ip_match"] for row in rows} == {"False"}
    assert {row["note"] for row in rows} == {"ip_mismatch"}
    totals = {row["group"]: row for row in read_csv(out / "summary.csv") if row["check"] == "overall"}
    assert tuple(totals["all"][key] for key in (*compare.OUTCOMES, "agreement_rate")) == ("15", "1", "1", "93.75%")
    assert json.loads(totals["all"]["skipped_modes"]) == {"demo": 1, "baseline": 1}
    assert json.loads(totals["all"]["ip_mismatch_hosts"]) == ["=example.vn"]
    assert totals["ip_match"]["agreement_rate"] == "—"
    assert totals["ip_mismatch"]["agreement_rate"] == "93.75%"
    markdown = (out / "summary.md").read_text(encoding="utf-8")
    assert all(value in markdown for value in ("Cách đọc", "=example.vn", "malformed.json", "demo: 1, baseline: 1"))


def test_no_pairs_exits_nonzero_and_reports_why(tmp_path):
    assert compare.main(["compare", "--ours-dir", str(tmp_path), "--ssllabs-dir", str(tmp_path),
                         "--out", str(tmp_path / "out")]) == 1


def test_local_api_pagination_with_mocked_urllib(reports, monkeypatch):
    local, _ = reports
    queries = []

    monkeypatch.setenv("API_TOKEN", "test-only")

    def open_url(request, *, timeout):
        assert request.get_header("Authorization") == "Bearer test-only"
        url = request.full_url
        assert url.startswith("http://127.0.0.1:8000/api/v1/scan-jobs")
        if url.endswith("/report"):
            return io.BytesIO(json.dumps(local).encode())
        params = parse_qs(urlsplit(url).query)
        assert params["status"] == ["completed"] and int(params["limit"][0]) <= 100
        offset = int(params["offset"][0])
        queries.append(offset)
        jobs = [{"id": f"job-{i}"} for i in range(offset, min(offset + 100, 101))]
        return io.BytesIO(json.dumps(jobs).encode())

    monkeypatch.setattr(compare.request, "build_opener", lambda *handlers: SimpleNamespace(open=open_url))
    skipped = []
    assert len(list(compare.local_reports("http://127.0.0.1:8000", skipped))) == 101
    assert not skipped
    assert queries == [0, 100]
    with pytest.raises(ValueError, match="loopback"):
        list(compare.local_reports("http://192.0.2.12:8000", []))


def test_compare_reads_actual_job_report_shape(reports, client, database_url, tmp_path, monkeypatch):
    local, labs = reports
    domain = client.post("/api/v1/domains", json={"name": "example.vn"}).json()

    def scan(host, config, mode):
        result = demo.scan(host, config)
        if mode == "live":
            observed = local["results"][0]
            result.update(endpoint=observed["endpoint"], normalized=observed["normalized"],
                          parameters={**config, "adapter": "native-v1"})
        return result

    with TestClient(create_app(Settings(database_url=database_url, scan_mode="live"))) as live:
        assert live.post(compare.JOB_PATH, json={"domain_id": domain["id"]}).status_code == 201
        assert process_one(live.app.state.sessions, "live", scan)
    assert client.post(compare.JOB_PATH, json={"domain_id": domain["id"]}).status_code == 201
    assert process_one(client.app.state.sessions, "demo", scan)
    assert client.post(compare.JOB_PATH, json={"domain_id": domain["id"]}).status_code == 201

    def open_url(request, *, timeout):
        target = urlsplit(request.full_url)
        response = client.get(target.path + ("?" + target.query if target.query else ""))
        assert response.status_code == 200
        return io.BytesIO(response.content)

    monkeypatch.setattr(compare.request, "build_opener", lambda *handlers: SimpleNamespace(open=open_url))
    save_json(tmp_path / "labs.json", labs)
    out = tmp_path / "out"
    assert compare.main(["compare", "--ours-api", "http://127.0.0.1:8000", "--ssllabs-dir", str(tmp_path),
                         "--out", str(out)]) == 0
    rows = read_csv(out / "comparisons.csv")
    assert len(rows) == 17
    assert {row["result"] for row in rows} == {"agree"}
    summary = (out / "summary.md").read_text(encoding="utf-8")
    assert "demo: 1, baseline: 0" in summary
    assert "thiếu tên miền hoặc kết quả quét" not in summary


def test_fetch_retries_429_and_polls_without_network(reports, tmp_path, monkeypatch, capsys):
    _, labs = reports
    calls = []
    delays = []

    def open_url(query, *, timeout):
        parsed = urlsplit(query.full_url)
        assert parsed.scheme == "https" and parsed.netloc == "api.ssllabs.com"
        assert parsed.path == "/api/v4/analyze"
        assert parse_qs(parsed.query) == {"host": ["example.vn"], "publish": ["off"], "fromCache": ["on"],
                                         "maxAge": ["24"], "all": ["done"]}
        assert query.get_header("Email") == "test@example.vn"
        calls.append(query)
        if len(calls) == 1:
            raise HTTPError(query.full_url, 429, "Rate limited", {"Retry-After": "23"}, None)
        payload = {"status": "IN_PROGRESS"} if len(calls) == 2 else labs
        return io.BytesIO(json.dumps(payload).encode())

    monkeypatch.setattr(compare.request, "build_opener", lambda *handlers: SimpleNamespace(open=open_url))
    monkeypatch.setattr(compare.time, "sleep", delays.append)
    hosts = tmp_path / "hosts.txt"
    hosts.write_text("# synthetic host\nEXAMPLE.VN.\nexample.vn\n", encoding="utf-8")
    assert compare.main(["fetch", "--hosts", str(hosts), "--email", "test@example.vn", "--out", str(tmp_path)]) == 0
    assert len(calls) == 3
    assert delays == [23, 10]
    assert json.loads((tmp_path / "example.vn.json").read_text(encoding="utf-8")) == labs
    assert "/api/v4/register" in capsys.readouterr().err


@pytest.mark.parametrize("host", ["https://example.vn", "localhost", "192.0.2.1", "../example.vn", "example.vn.."])
def test_fetch_rejects_invalid_hosts(host):
    with pytest.raises(ValueError):
        compare.fetch_host_name(host)


@pytest.mark.parametrize("key_alg", ["EC", "ECC", "ecdsa"])
def test_documented_group_field_case_and_ec_spellings(reports, key_alg):
    # API v4 docs spell NamedGroup fields "Id"/"Name" and do not fix the EC key spelling.
    _, labs = reports
    labs["endpoints"][0]["details"]["namedGroups"] = {"list": [{"Id": 24, "Name": "secp384r1"}]}
    labs["certs"][1]["keyAlg"] = key_alg
    values = observations(reports)
    assert values["supports_p256_or_p384"] == (True, True, "agree")
    assert values["cert_key"][2] == "agree"


def test_fetch_unregistered_email_stops_with_clear_error():
    def open_url(query, timeout):
        raise HTTPError(query.full_url, 441, "unauthorized", {}, io.BytesIO(b"{}"))
    with pytest.raises(PermissionError, match="441"):
        compare.fetch_report("example.vn", "a@example.org", open_url)


def test_fetch_retries_after_read_timeout(reports, monkeypatch):
    _, labs = reports
    calls = []
    def open_url(query, timeout):
        calls.append(1)
        if len(calls) == 1:
            raise TimeoutError("The read operation timed out")
        return io.BytesIO(json.dumps(labs).encode())
    monkeypatch.setattr(compare.time, "sleep", lambda seconds: None)
    assert compare.fetch_report("example.vn", "a@example.org", open_url)["status"] == "READY"
    assert len(calls) == 2


def test_cert_key_agrees_with_any_served_chain(reports):
    # Cloudflare-style endpoint: an RSA chain first, an ECDSA chain second.
    _, labs = reports
    labs["certs"].append({"id": "rsa-leaf", "keyAlg": "RSA", "keySize": 2048})
    labs["endpoints"][0]["details"]["certChains"] = [{"certIds": ["rsa-leaf"]}, {"certIds": ["leaf", "intermediate"]}]
    assert observations(reports)["cert_key"] == (("ECDSA", 256), ("ECDSA", 256), "agree")
    labs["endpoints"][0]["details"]["certChains"] = [{"certIds": ["rsa-leaf"]}]
    assert observations(reports)["cert_key"] == (("ECDSA", 256), ("RSA", 2048), "disagree")


def test_unreachable_ssllabs_endpoint_is_skipped_not_unsupported(reports):
    local, labs = reports
    labs["endpoints"][0]["statusMessage"] = "Unable to connect to the server"
    labs["endpoints"][0]["details"] = {}
    skipped = []
    rows, _ = compare.compare_reports([("local", local)], [("labs", labs)], skipped)
    assert rows == [] and any("Ready" in reason for reason in skipped)

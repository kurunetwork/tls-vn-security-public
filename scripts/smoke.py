"""End-to-end smoke test against running Compose/native services (demo mode)."""
import argparse
import os
import time

import httpx


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--api", default="http://127.0.0.1:8000")
    parser.add_argument("--dashboard", default="http://127.0.0.1:8501")
    args = parser.parse_args()
    token = os.environ.get("API_TOKEN")
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    with httpx.Client(base_url=args.api, timeout=15, headers=headers) as client:
        response = client.get("/api/v1/settings")
        response.raise_for_status()
        if response.json()["scan_mode"] != "demo":
            raise SystemExit("Smoke test requires SCAN_MODE=demo")
        response = client.post("/api/v1/domains/import", json={"domains": ["smoke.example.vn"], "source": "smoke"})
        response.raise_for_status()
        domains = client.get("/api/v1/domains", params={"limit": 100}).json()
        domain = next(item for item in domains if item["name"] == "smoke.example.vn")
        response = client.post("/api/v1/scan-jobs", json={"domain_id": domain["id"]})
        response.raise_for_status()
        job_id = response.json()["id"]
        path = f"/api/v1/scan-jobs/{job_id}"
        for _ in range(60):
            job = client.get(path).json()
            if job["status"] in {"completed", "failed"}:
                break
            time.sleep(0.5)
        assert job["status"] == "completed", job
        report = client.get(path + "/report").json()
        assert report["results"][0]["parameters"]["mode"] == "demo"
        # The count grows with the rule packs; check presence and evidence instead.
        findings = report["results"][0]["evaluations"][0]["findings"]
        assert findings and all(item["evidence"] for item in findings), findings
        for format in ("json", "csv", "html"):
            client.get(path + f"/report?format={format}").raise_for_status()
        httpx.get(args.dashboard + "/_stcore/health", timeout=10).raise_for_status()
        print("PASS: domain -> durable job -> worker -> observations -> evaluation -> reports + dashboard health")


if __name__ == "__main__":
    main()

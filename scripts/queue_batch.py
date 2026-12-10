"""Import a host list and resume queueing it through the local TLS API."""

import argparse
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener


DOMAINS = "/api/v1/domains"
JOBS = "/api/v1/scan-jobs"
IMPORT_SIZE = 1000
PAGE_SIZE = 100


class NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def local_api(value):
    try:
        url = urlsplit(value)
        if (url.scheme in {"http", "https"} and url.hostname == "127.0.0.1"
                and url.netloc in {"127.0.0.1", f"127.0.0.1:{url.port}"}
                and url.path in {"", "/"} and not url.query and not url.fragment):
            return value.rstrip("/")
    except ValueError:
        pass
    raise argparse.ArgumentTypeError("--api phải dùng địa chỉ 127.0.0.1")


def timestamp(value):
    try:
        parsed = datetime.fromisoformat(value)
        if parsed.tzinfo is not None:
            return parsed.astimezone(timezone.utc)
    except ValueError:
        pass
    raise argparse.ArgumentTypeError("Cần thời điểm ISO 8601 có múi giờ")


def api_request(api, path, body=None):
    data = None if body is None else json.dumps(body).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    token = os.environ.get("API_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = Request(api + path, data=data, headers=headers)
    opener = build_opener(ProxyHandler({}), NoRedirects())
    try:
        with opener.open(request, timeout=60) as response:
            return json.load(response)
    except HTTPError as exc:
        with exc:
            detail = exc.read(2000).decode("utf-8", errors="replace")
        raise RuntimeError(f"HTTP {exc.code} {path} — {detail}") from None
    except URLError as exc:
        raise RuntimeError(f"{path} — {exc.reason}") from None


def pages(api, path, **filters):
    offset = 0
    while True:
        query = urlencode(dict(filters, limit=PAGE_SIZE, offset=offset))
        page = api_request(api, f"{path}?{query}")
        yield from page
        if len(page) < PAGE_SIZE:
            return
        offset += len(page)


def print_summary(counts):
    print("Tổng kết — " + ", ".join(f"{label} {value}" for label, value in counts.items()))


def queue_batch(args):
    hosts = [line.strip() for line in args.hosts.read_text(encoding="utf-8-sig").splitlines()
             if line.strip() and not line.lstrip().startswith("#")][:args.limit]
    chunks = range(0, len(hosts), IMPORT_SIZE)
    if args.dry_run:
        print_summary({"dòng đã chọn": len(hosts), "lô dự kiến": len(chunks),
                       "dòng trùng nguyên văn": len(hosts) - len(set(hosts)),
                       "đã nhập": 0, "đã xếp hàng": 0})
        print("Chạy thử cục bộ. API sẽ xác thực tên miền và kiểm tra job khi chạy thật.")
        return 0

    counts = {"đã nhập": 0, "trùng": 0, "từ chối": 0, "đã xếp hàng": 0, "bỏ qua": 0}
    domains = {}
    duplicates = set()
    config = {"port": args.port, "timeout_seconds": args.timeout}
    identity = json.dumps([args.api, args.source, config, hosts], ensure_ascii=False).encode("utf-8")
    marker = args.hosts.with_name(f".queue-batch-{hashlib.sha256(identity).hexdigest()[:24]}.state")
    try:
        if not hosts:
            return 0
        mode = api_request(args.api, "/api/v1/settings")["scan_mode"]
        if mode not in {"demo", "live"}:
            raise RuntimeError(f"Chế độ scan không xác định: {mode!r}")
        for start in chunks:
            batch = hosts[start:start + IMPORT_SIZE]
            response = api_request(args.api, DOMAINS + "/import", {"domains": batch, "source": args.source})
            domains.update((domain["name"], domain["id"]) for domain in response["created"])
            duplicates.update(response["duplicates"])
            counts["đã nhập"] += len(response["created"])
            counts["trùng"] += len(response["duplicates"])
            counts["từ chối"] += len(response["rejected"])
            for item in response["rejected"]:
                print(f"Từ chối mục {start + item['index'] + 1} {item['value']!r} — {item['reason']}")
            print(f"Đã gửi {start + len(batch)}/{len(hosts)} mục để nhập", flush=True)

        missing = duplicates.difference(domains)
        if missing:
            for domain in pages(args.api, DOMAINS):
                if domain["name"] in missing:
                    domains[domain["name"]] = domain["id"]
                    missing.remove(domain["name"])
                    if not missing:
                        break
        if missing:
            raise RuntimeError(f"Không tìm thấy ID của {len(missing)} tên miền trùng")

        since = args.since
        if since is None and marker.exists():
            since = datetime.fromtimestamp(marker.stat().st_mtime, timezone.utc)
        pending = set(domains.values())
        if pending:
            for job in pages(args.api, JOBS):
                if job["domain_id"] in pending and (
                    job["status"] in {"queued", "running"}
                    or (since is not None and timestamp(job["created_at"]) >= since)
                ):
                    pending.remove(job["domain_id"])
                    if not pending:
                        break
        counts["bỏ qua"] = len(domains) - len(pending)
        if mode == "live" and len(pending) > 100:
            print(f"CẢNH BÁO — {len(pending)} job live có thể quét máy chủ bên thứ ba. "
                  "Chỉ tiếp tục khi được phép bằng --yes.", file=sys.stderr)
            if not args.yes:
                return 2

        if pending and since is None:
            marker.touch(exist_ok=False)
        for name, domain_id in domains.items():
            if domain_id in pending:
                api_request(args.api, JOBS, {"domain_id": domain_id, "config": config})
                counts["đã xếp hàng"] += 1
                print(f"Đã xếp hàng {counts['đã xếp hàng']}/{len(pending)} — {name}", flush=True)
        return 0
    finally:
        print_summary(counts)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hosts", type=Path, required=True, help="UTF-8, mỗi dòng một tên miền hoặc URL")
    parser.add_argument("--api", type=local_api, default="http://127.0.0.1:8000")
    parser.add_argument("--source", default="batch")
    parser.add_argument("--port", type=int, default=443)
    parser.add_argument("--timeout", type=int, default=30)
    parser.add_argument("--limit", type=int)
    parser.add_argument("--since", type=timestamp, help="Dùng mốc ISO 8601 thay cho tệp trạng thái cạnh danh sách")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--yes", action="store_true")
    args = parser.parse_args(argv)
    args.source = args.source.strip()
    if not 1 <= len(args.source) <= 200:
        parser.error("--source phải có từ 1 đến 200 ký tự")
    if not 1 <= args.port <= 65535 or not 1 <= args.timeout <= 120:
        parser.error("--port phải trong 1–65535 và --timeout phải trong 1–120")
    if args.limit is not None and args.limit < 1:
        parser.error("--limit phải lớn hơn 0")
    try:
        return queue_batch(args)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"Lỗi — {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

"""Compare observed TLS facts with saved Qualys SSL Labs reports."""

import argparse
import csv
import html
import ipaddress
import json
import os
import re
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from urllib import error, parse, request

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from reports.export import safe_csv


TLS_VERSIONS = (
    ("tls10_supported", "TLSv1", "1.0", 0x0301),
    ("tls11_supported", "TLSv1.1", "1.1", 0x0302),
    ("tls12_supported", "TLSv1.2", "1.2", 0x0303),
    ("tls13_supported", "TLSv1.3", "1.3", 0x0304),
)
CHECKS = (
    "ssl_accepted", *(row[0] for row in TLS_VERSIONS), "negotiated_cipher_listed",
    "accepts_3des", "accepts_null_or_anon", "supports_p256_or_p384", "cert_key",
    "ocsp_stapling", "hsts_present", "secure_renegotiation", "client_renegotiation",
    "compression", "heartbeat", "fallback_scsv",
)
COMPARISON_COLUMNS = ("host", "our_ip", "ssllabs_ip", "ip_match", "check", "ours", "ssllabs", "result", "note")
OUTCOMES = ("agree", "disagree", "not_comparable")
ANALYZE_URL = "https://api.ssllabs.com/api/v4/analyze"
JOB_PATH = "/api/v1/scan-jobs"
PAGE_SIZE = 100


def obj(value):
    return value if isinstance(value, dict) else {}


def typed(value, value_type):
    return value if type(value) is value_type else None


def host_key(value):
    return value.strip().removesuffix(".").lower() if isinstance(value, str) else ""


def endpoint_ip(value):
    if isinstance(value, str):
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            pass
    return None


def group_name(item):
    return item.get("Name", item.get("name"))


def includes(items, predicate):
    """Keep an affirmative observation even when another entry is incomplete."""
    if not isinstance(items, list):
        return None
    values = [predicate(obj(item)) for item in items]
    if True in values:
        return True
    return None if None in values else False


def protocol_supported(protocol, name, version=None):
    protocol_name = typed(protocol.get("name"), str)
    if protocol_name is None:
        return None
    if protocol_name.upper() != name:
        return False
    if version is None:
        return True
    actual = typed(protocol.get("version"), str)
    return None if actual is None else actual == version or (actual == "1" and version == "1.0")


def suite_lists(details):
    suites = details.get("suites")
    if not isinstance(suites, list):
        return [], False
    groups = [obj(group).get("list") for group in suites]
    return [item for group in groups if isinstance(group, list) for item in group], all(
        isinstance(group, list) for group in groups
    )


def suite_support(suites, complete, predicate):
    found = includes(suites, lambda suite: predicate(suite["name"].upper())
                     if isinstance(suite.get("name"), str) else None)
    return found if complete or found is True else None


def negotiated_check(normalized, details):
    cipher_id = typed(normalized.get("negotiated_cipher_id"), int)
    version = normalized.get("negotiated_version")
    protocol = next((code for _, label, _, code in TLS_VERSIONS if label == version), None)
    suites = details.get("suites")
    lists = [obj(group).get("list") for group in suites
             if protocol is not None and obj(group).get("protocol") == protocol] if isinstance(suites, list) else []
    ids = [typed(obj(suite).get("id"), int) for group in lists if isinstance(group, list) for suite in group]
    if cipher_id is not None and cipher_id in ids:
        return cipher_id, sorted({value for value in ids if value is not None}), True
    if not lists or not all(isinstance(group, list) for group in lists) or None in ids:
        return cipher_id, None, None
    return cipher_id, sorted(set(ids)), False if cipher_id is not None else None


def key_value(algorithm, bits):
    if not isinstance(algorithm, str) or not algorithm or type(bits) is not int or bits <= 0:
        return None
    # The API docs do not fix the EC spelling; accept the common ones.
    return ("ECDSA" if algorithm.upper() in {"EC", "ECC", "ECDSA"} else algorithm.upper(), bits)


def ssl_labs_keys(report, details):
    """Leaf key of every certificate chain (servers such as Cloudflare serve RSA and ECDSA chains)."""
    chains = details.get("certChains")
    certs = {obj(cert).get("id"): obj(cert) for cert in report.get("certs") or [] if isinstance(cert, dict)}
    keys = []
    for chain in chains if isinstance(chains, list) else []:
        ids = obj(chain).get("certIds")
        if isinstance(ids, list) and ids and ids[0] in certs:
            key = key_value(certs[ids[0]].get("keyAlg"), certs[ids[0]].get("keySize"))
            if key is not None and key not in keys:
                keys.append(key)
    if not keys:
        cert = obj(details.get("cert"))
        key = key_value(cert.get("keyAlg"), cert.get("keySize"))
        keys = [key] if key is not None else []
    return keys


def matching_key(ours, keys):
    # Agree when our leaf matches any chain the endpoint serves; otherwise show the first.
    return ours if ours in keys else (keys[0] if keys else None)


def bit(value, mask):
    return bool(value & mask) if type(value) is int and value >= 0 else None


def observations(result, report, endpoint):
    """Yield each check, its observed values and its three-way verdict."""
    normalized = obj(result.get("normalized"))
    fields = obj(normalized.get("observation_fields"))
    details = obj(endpoint.get("details"))
    protocols = details.get("protocols")
    versions = obj(normalized.get("supported_versions"))
    suites, complete_suites = suite_lists(details)
    renegotiation = details.get("renegSupport")
    compression = typed(fields.get("compression_method"), int)
    hsts = typed(obj(normalized.get("http")).get("hsts"), list)
    hsts_status = typed(obj(details.get("hstsPolicy")).get("status"), str)
    pairs = {
        "ssl_accepted": (typed(fields.get("accepts_ssl"), bool),
                         includes(protocols, lambda item: protocol_supported(item, "SSL"))),
        **{check: (typed(versions.get(label), bool),
                   includes(protocols, lambda item: protocol_supported(item, "TLS", version)))
           for check, label, version, _ in TLS_VERSIONS},
        "accepts_3des": (typed(fields.get("accepts_3des"), bool),
                         suite_support(suites, complete_suites, lambda name: "3DES" in name or "DES_CBC" in name)),
        "accepts_null_or_anon": (typed(fields.get("accepts_null_or_anon"), bool),
                                 suite_support(suites, complete_suites,
                                               lambda name: "_NULL_" in name or "_ANON_" in name)),
        "supports_p256_or_p384": (typed(fields.get("supports_p256_or_p384"), bool),
                                  includes(obj(details.get("namedGroups")).get("list"),
                                           # API v4 docs spell NamedGroup fields "Id"/"Name".
                                           lambda item: group_name(item).lower() in {"secp256r1", "secp384r1"}
                                           if isinstance(group_name(item), str) else None)),
        "cert_key": (our_key := key_value(fields.get("certificate_key_algorithm"), fields.get("certificate_key_bits")),
                     matching_key(our_key, ssl_labs_keys(report, details))),
        "ocsp_stapling": (typed(fields.get("ocsp_stapled"), bool), typed(details.get("ocspStapling"), bool)),
        "hsts_present": (bool(hsts) if hsts is not None else None,
                         hsts_status == "present" if hsts_status else None),
        "secure_renegotiation": (typed(fields.get("secure_renegotiation"), bool), bit(renegotiation, 2)),
        "client_renegotiation": (typed(fields.get("client_renegotiation_accepted"), bool), bit(renegotiation, 1 | 4)),
        "compression": (compression != 0 if compression is not None else None, bit(details.get("compressionMethods"), 1)),
        "heartbeat": (typed(fields.get("heartbeat"), bool), typed(details.get("heartbeat"), bool)),
        "fallback_scsv": (typed(fields.get("fallback_scsv_rejected"), bool), typed(details.get("fallbackScsv"), bool)),
    }
    for check in CHECKS:
        if check == "negotiated_cipher_listed":
            ours, labs, agree = negotiated_check(normalized, details)
        else:
            ours, labs = pairs[check]
            agree = ours == labs if ours is not None and labs is not None else None
        verdict = "not_comparable" if agree is None else "agree" if agree else "disagree"
        yield check, ours, labs, verdict


def json_files(directory, skipped):
    if not directory.is_dir():
        raise ValueError(f"Không tìm thấy thư mục {directory}")
    for path in sorted(directory.glob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8-sig"))
            if not isinstance(data, dict):
                raise ValueError("JSON phải chứa một đối tượng")
        except (OSError, ValueError) as exc:
            skipped.append(f"{path} ({exc})")
            continue
        yield str(path), data


def compare_reports(ours, labs, skipped):
    """Compare labeled report objects without reading files or making requests."""
    by_host = {}
    used_hosts = set()
    for source, report in labs:
        host = host_key(report.get("host"))
        endpoints = report.get("endpoints")
        if not host or not isinstance(endpoints, list) or not any(isinstance(item, dict) for item in endpoints):
            skipped.append(f"{source} (thiếu host hoặc endpoint SSL Labs)")
        elif host in by_host:
            skipped.append(f"{source} (trùng host SSL Labs {host})")
        else:
            by_host[host] = source, report

    rows = []
    skipped_modes = Counter()
    for source, report in ours:
        host = host_key(obj(report.get("domain")).get("name"))
        results = report.get("results")
        if not host or not isinstance(results, list) or not results:
            skipped.append(f"{source} (thiếu tên miền hoặc kết quả quét)")
            continue
        first_row = len(rows)
        reasons = Counter()
        for result in map(obj, results):
            # The report API uses parameters.mode. Existing reports default to live if omitted.
            mode = obj(result.get("parameters")).get("mode", "live")
            if mode != "live":
                skipped_modes[str(mode)] += 1
                reasons[f"chế độ {mode}"] += 1
                continue
            if host not in by_host:
                reasons["không có báo cáo SSL Labs cùng host"] += 1
                continue
            _, lab = by_host[host]
            # An endpoint SSL Labs could not reach (e.g. "Unable to connect") has empty details, not "unsupported".
            endpoints = [item for item in map(obj, lab["endpoints"]) if endpoint_ip(item.get("ipAddress"))
                         and item.get("statusMessage", "Ready") == "Ready"]
            local = obj(result.get("endpoint"))
            our_ip = endpoint_ip(local.get("ip"))
            match = next((item for item in endpoints if endpoint_ip(item["ipAddress"]) == our_ip), None)
            endpoint = match or next((item for item in endpoints
                                      if "Ready" in (item.get("statusMessage"), item.get("status"))), None)
            if endpoint is None:
                reasons["không có endpoint trùng IP hoặc ở trạng thái Ready"] += 1
                continue
            used_hosts.add(host)
            note = "" if match else "ip_mismatch"
            port = typed(local.get("port"), int)
            if port is not None and port != 443:
                note = " | ".join(filter(None, (note, f"cổng quét nội bộ {port} khác 443")))
            for check, local_value, lab_value, verdict in observations(result, lab, endpoint):
                rows.append((host, our_ip, endpoint["ipAddress"], match is not None, check,
                             local_value, lab_value, verdict, note))
        if reasons:
            reason = ", ".join(f"{count} kết quả {label}" for label, count in reasons.items())
            scope = "bỏ qua một phần" if len(rows) > first_row else "bỏ qua toàn bộ"
            skipped.append(f"{source} ({scope}, {reason})")
    for host, (source, _) in by_host.items():
        if host not in used_hosts:
            skipped.append(f"{source} (không ghép được với kết quả live)")
    return rows, skipped_modes


def write_csv(path, header, rows):
    with path.open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(map(safe_csv, header))
        writer.writerows(map(safe_csv, row) for row in rows)


def summary_rows(rows):
    for group, ip_match in (("all", None), ("ip_match", True), ("ip_mismatch", False)):
        counts = Counter((check, verdict) for _, _, _, matched, check, _, _, verdict, _ in rows
                         if ip_match is None or ip_match == matched)
        for check in (*CHECKS, "overall"):
            if check == "overall":
                values = [sum(counts[name, verdict] for name in CHECKS) for verdict in OUTCOMES]
            else:
                values = [counts[check, verdict] for verdict in OUTCOMES]
            comparable = values[0] + values[1]
            yield group, check, *values, f"{values[0] / comparable:.2%}" if comparable else "—"


def md_text(text):
    return html.escape(str(text)).replace("|", "&#124;").replace("\r", " ").replace("\n", " ")


def write_reports(out, rows, skipped, skipped_modes):
    out.mkdir(parents=True, exist_ok=True)
    summary = list(summary_rows(rows))
    hosts = {row[0] for row in rows}
    mismatches = {row[0] for row in rows if not row[3]}
    csv_values = ((host, our_ip, lab_ip, match, check,
                   json.dumps(ours, ensure_ascii=False) if ours is not None else None,
                   json.dumps(labs, ensure_ascii=False) if labs is not None else None, verdict, note)
                  for host, our_ip, lab_ip, match, check, ours, labs, verdict, note in rows)
    write_csv(out / "comparisons.csv", COMPARISON_COLUMNS, csv_values)
    groups = {"all": hosts, "ip_match": {row[0] for row in rows if row[3]}, "ip_mismatch": mismatches}
    summary_csv = (
        (group, check, yes, no, unknown, rate,
         len(groups[group]) if check == "overall" else None,
         json.dumps(sorted(mismatches), ensure_ascii=False) if (group, check) == ("all", "overall") else None,
         json.dumps(skipped, ensure_ascii=False) if (group, check) == ("all", "overall") else None,
         json.dumps(skipped_modes, ensure_ascii=False) if (group, check) == ("all", "overall") else None)
        for group, check, yes, no, unknown, rate in summary
    )
    write_csv(out / "summary.csv", ("group", "check", *OUTCOMES, "agreement_rate", "host_count",
                                   "ip_mismatch_hosts", "skipped_sources", "skipped_modes"), summary_csv)
    lines = [
        "# Đối chiếu SSL Labs", "",
        f"Số tên miền đã ghép cặp: **{len(hosts)}**.",
        f"Số tên miền có ít nhất một kết quả khác IP: **{len(mismatches)}**.", "",
        f"Số kết quả bị bỏ qua do chế độ quét: **{sum(skipped_modes.values())}** "
        f"(demo: {skipped_modes['demo']}, baseline: {skipped_modes['baseline']}).", "",
        "## Cách đọc", "",
        "Bảng dùng các quan sát TLS/HTTPS làm đơn vị đối chiếu. "
        "Tỷ lệ đồng thuận bằng số phép trùng khớp chia cho tổng số phép có thể đối chiếu. "
        "Dấu — biểu thị không có phép nào đủ dữ liệu. "
        "Khác biệt quan sát có thể do thời điểm đo hoặc IP khác nhau, chẳng hạn khi dùng CDN hoặc cân bằng tải. "
        "Mỗi kết quả live ghép được đóng góp một dòng cho từng phép kiểm tra.", "",
    ]
    labels = {"all": "Tất cả cặp", "ip_match": "Cặp trùng IP", "ip_mismatch": "Cặp khác IP"}
    for group, title in labels.items():
        lines.extend([f"## {title}", "",
                      "| Phép kiểm tra | Trùng khớp | Khác biệt | Chưa đối chiếu được | Tỷ lệ đồng thuận |",
                      "| --- | ---: | ---: | ---: | ---: |"])
        lines.extend(f"| {'Tổng cộng' if check == 'overall' else check} | {yes} | {no} | {unknown} | {rate} |"
                     for row_group, check, yes, no, unknown, rate in summary if row_group == group)
        lines.append("")
    lines.extend(["## Tên miền khác IP", ""])
    lines.extend([f"- {md_text(host)}" for host in sorted(mismatches)] or ["Không có."])
    lines.extend(["", "## Nguồn có kết quả bị bỏ qua", ""])
    lines.extend([f"- {md_text(source)}" for source in skipped] or ["Không có."])
    (out / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def local_reports(base, skipped):
    url = parse.urlsplit(base)
    ip = endpoint_ip(url.hostname)
    if (url.scheme != "http" or ip is None or not ipaddress.ip_address(ip).is_loopback
            or url.username is not None or url.path not in ("", "/") or url.query or url.fragment):
        raise ValueError("--ours-api cần địa chỉ HTTP loopback, ví dụ http://127.0.0.1:8000")
    if url.port is not None and url.port == 0:
        raise ValueError("Cổng API không hợp lệ")
    # Do not send even loopback traffic through a proxy or follow a redirect.
    opener = request.build_opener(request.ProxyHandler({}), NoRedirect())
    token = os.environ.get("API_TOKEN")
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    base = base.rstrip("/") + JOB_PATH
    limit = PAGE_SIZE
    offset = 0
    while True:
        query = parse.urlencode({"status": "completed", "limit": limit, "offset": offset})
        with opener.open(request.Request(f"{base}?{query}", headers=headers), timeout=30) as response:
            jobs = json.load(response)
        if not isinstance(jobs, list):
            raise ValueError("API phải trả về danh sách tác vụ")
        for job in map(obj, jobs):
            job_id = job.get("id")
            if not isinstance(job_id, str) or not job_id:
                skipped.append("API (tác vụ thiếu id)")
                continue
            source = f"{base}/{parse.quote(job_id, safe='')}/report"
            try:
                with opener.open(request.Request(source, headers=headers), timeout=30) as response:
                    report = json.load(response)
                if not isinstance(report, dict):
                    raise ValueError("JSON phải chứa một đối tượng")
            except (OSError, ValueError) as exc:
                skipped.append(f"{source} ({exc})")
                continue
            yield source, report
        if len(jobs) < limit:
            return
        offset += limit


def fetch_host_name(line):
    # Stdlib IDNA keeps this script runnable without the backend dependencies.
    try:
        name = line.encode("idna").decode("ascii").lower().removesuffix(".")
    except UnicodeError:
        raise ValueError(f"Tên miền không hợp lệ: {line}")
    labels = name.split(".")
    if (len(name) > 253 or len(labels) < 2 or labels[-1].isdigit()
            or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels)):
        raise ValueError(f"Tên miền không hợp lệ: {line}")
    return name


def retry_delay(header):
    if not header:
        return 0
    if header.isascii() and header.isdecimal():
        return int(header)
    try:
        date = parsedate_to_datetime(header)
        return (date - datetime.now(timezone.utc)).total_seconds()
    except (ValueError, TypeError, OverflowError):
        return 0


def fetch_report(host, email, open_url):
    params = parse.urlencode(dict(host=host, publish="off", fromCache="on", maxAge=24, all="done"))
    query = request.Request(f"{ANALYZE_URL}?{params}", headers={"email": email})
    deadline = time.monotonic() + 60 * 60
    backoff = 10
    while time.monotonic() < deadline:
        try:
            with open_url(query, timeout=30) as response:
                report = json.load(response)
        except error.HTTPError as exc:
            exc.close()
            if exc.code == 441:
                raise PermissionError("SSL Labs từ chối (441): email chưa đăng ký qua /api/v4/register") from None
            if exc.code not in (429, 503, 529):
                raise
            delay = max(backoff, retry_delay(exc.headers.get("Retry-After") if exc.headers else None))
            backoff = min(backoff * 2, 120)
        except (TimeoutError, error.URLError):
            # A slow or dropped poll is transient; keep polling until the overall deadline.
            delay, backoff = backoff, min(backoff * 2, 120)
        else:
            status = obj(report).get("status")
            if status == "READY" and host_key(obj(report).get("host")) == host:
                return report
            if status not in ("DNS", "IN_PROGRESS"):
                raise ValueError(f"{host}: trạng thái hoặc host phản hồi không hợp lệ ({status})")
            delay = backoff = 10
        if time.monotonic() + delay >= deadline:
            break
        time.sleep(delay)
    raise TimeoutError(f"{host}: hết thời gian chờ SSL Labs")


def fetch(args):
    hosts = dict.fromkeys(fetch_host_name(line) for raw in args.hosts.read_text(encoding="utf-8-sig").splitlines()
                          if (line := raw.strip()) and not line.startswith("#"))
    if not hosts:
        raise ValueError("Danh sách tên miền trống")
    email = args.email.strip()
    if not re.fullmatch(r"[^\s@]+@[^\s@]+", email) or not email.isascii():
        raise ValueError("Email không hợp lệ")
    print("SSL Labs yêu cầu email đã đăng ký qua /api/v4/register (không nhận Gmail/Yahoo/Hotmail) "
          "và chấp nhận điều khoản sử dụng. "
          "Danh sách tên miền sẽ được gửi cho bên thứ ba Qualys SSL Labs.", file=sys.stderr)
    args.out.mkdir(parents=True, exist_ok=True)
    opener = request.build_opener(NoRedirect())
    failed = 0
    for host in hosts:
        try:
            report = fetch_report(host, email, opener.open)
            (args.out / f"{host}.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n",
                                                  encoding="utf-8")
        except (OSError, ValueError) as exc:
            print(f"{host}: {exc}", file=sys.stderr)
            failed += 1
    return int(failed > 0)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    compare = commands.add_parser("compare", help="Đối chiếu báo cáo đã lưu")
    source = compare.add_mutually_exclusive_group(required=True)
    source.add_argument("--ours-dir", type=Path)
    source.add_argument("--ours-api")
    compare.add_argument("--ssllabs-dir", type=Path, required=True)
    compare.add_argument("--out", type=Path, required=True)
    download = commands.add_parser("fetch", help="Tải báo cáo từ SSL Labs qua Internet")
    download.add_argument("--hosts", type=Path, required=True)
    download.add_argument("--email", required=True)
    download.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "fetch":
            return fetch(args)
        skipped = []
        ours = json_files(args.ours_dir, skipped) if args.ours_dir else local_reports(args.ours_api, skipped)
        rows, skipped_modes = compare_reports(ours, json_files(args.ssllabs_dir, skipped), skipped)
        write_reports(args.out, rows, skipped, skipped_modes)
    except (OSError, ValueError) as exc:
        parser.exit(2, f"{exc}\n")
    if not rows:
        print("Không có cặp báo cáo dùng được.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    sys.exit(main())

"""Before/after check of the Apache and Nginx recommendations on local web servers.

For each server it starts two throw-away instances on 127.0.0.1 with configs written to a
temp folder: a typical legacy config and the project template (reports/templates/*.conf).
Both are scanned in-process with the real scanner and rule engine, and the script prints
which rules change.

The lab issues its own CA, a server certificate with SAN, serverAuth EKU and an OCSP URL,
and runs an OCSP responder on 127.0.0.1, so certificate trust, HSTS and OCSP stapling are
really measured. The CA is trusted only inside this process (SSL_CERT_FILE); loopback
targets are allowed only inside this process too. The API and worker keep refusing private
targets, and the web servers' own config files are never touched.

    python scripts/lab_server.py --server apache --httpd C:/xampp/apache/bin/httpd.exe
    python scripts/lab_server.py --server nginx --nginx .tmp/tools/nginx-1.30.8/nginx.exe
"""

import argparse
import base64
import datetime
import http.server
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509 import ocsp
from cryptography.x509.oid import AuthorityInformationAccessOID, ExtendedKeyUsageOID, NameOID

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from rules.engine import evaluate  # noqa: E402
from scanner import native  # noqa: E402

HOST = "lab.test"
APACHE_MODULES = ("ssl", "headers", "socache_shmcb", "authz_core", "mime", "dir")
LEGACY_CIPHERS = "AES128-SHA:AES256-SHA:ECDHE-RSA-AES128-SHA:ALL:@SECLEVEL=0"


# ---------------------------------------------------------------- lab PKI and OCSP

def _name(common_name):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _pem_key(key):
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def write_pki(folder, ocsp_url):
    """Lab CA plus a server certificate that satisfies the certificate rules."""
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca = (x509.CertificateBuilder().subject_name(_name("TLS VN Lab CA")).issuer_name(_name("TLS VN Lab CA"))
          .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now - datetime.timedelta(minutes=5)).not_valid_after(now + datetime.timedelta(days=30))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                                       content_commitment=False, key_encipherment=False, data_encipherment=False,
                                       key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
          .sign(ca_key, hashes.SHA256()))
    key = ec.generate_private_key(ec.SECP256R1())
    leaf = (x509.CertificateBuilder().subject_name(_name(HOST)).issuer_name(ca.subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5)).not_valid_after(now + datetime.timedelta(days=7))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=False, crl_sign=False,
                                         content_commitment=False, key_encipherment=False, data_encipherment=False,
                                         key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(HOST)]), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
            .add_extension(x509.AuthorityInformationAccess([x509.AccessDescription(
                AuthorityInformationAccessOID.OCSP, x509.UniformResourceIdentifier(ocsp_url))]), critical=False)
            .sign(ca_key, hashes.SHA256()))
    pem = serialization.Encoding.PEM
    (folder / "ca.pem").write_bytes(ca.public_bytes(pem))
    (folder / "key.pem").write_bytes(_pem_key(key))
    (folder / "fullchain.pem").write_bytes(leaf.public_bytes(pem) + ca.public_bytes(pem))
    return ca, ca_key, leaf


def start_ocsp(port, ca, ca_key, leaf):
    """OCSP responder on 127.0.0.1 answering 'good' for the lab certificate only."""

    class Handler(http.server.BaseHTTPRequestHandler):
        def _answer(self, der):
            try:
                request = ocsp.load_der_ocsp_request(der)
                if request.serial_number != leaf.serial_number:
                    body = ocsp.OCSPResponseBuilder.build_unsuccessful(ocsp.OCSPResponseStatus.UNAUTHORIZED)
                else:
                    now = datetime.datetime.now(datetime.timezone.utc)
                    body = (ocsp.OCSPResponseBuilder()
                            .add_response(cert=leaf, issuer=ca, algorithm=request.hash_algorithm,
                                          cert_status=ocsp.OCSPCertStatus.GOOD, this_update=now,
                                          next_update=now + datetime.timedelta(hours=1),
                                          revocation_time=None, revocation_reason=None)
                            .responder_id(ocsp.OCSPResponderEncoding.HASH, ca)
                            .sign(ca_key, hashes.SHA256()))
                data = body.public_bytes(serialization.Encoding.DER)
            except ValueError:
                data = ocsp.OCSPResponseBuilder.build_unsuccessful(
                    ocsp.OCSPResponseStatus.MALFORMED_REQUEST).public_bytes(serialization.Encoding.DER)
            self.send_response(200)
            self.send_header("Content-Type", "application/ocsp-response")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):
            self._answer(self.rfile.read(int(self.headers.get("Content-Length", 0))))

        def do_GET(self):
            self._answer(base64.b64decode(urllib.parse.unquote(self.path.lstrip("/"))))

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


# ---------------------------------------------------------------- server configs

def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def apache_conf(binary, work, port, files, recommended):
    server_root = Path(binary).resolve().parents[1].as_posix()
    loads = "\n".join(f"LoadModule {mod}_module modules/mod_{mod}.so" for mod in APACHE_MODULES)
    if recommended:
        vhost = (ROOT / "reports" / "templates" / "apache.conf").read_text(encoding="utf-8")
        vhost = (vhost.replace("<VirtualHost *:443>", f"<VirtualHost 127.0.0.1:{port}>")
                 .replace("ServerName example.vn", f"ServerName {HOST}")
                 .replace("/path/to/fullchain.pem", files["chain"]).replace("/path/to/privkey.pem", files["key"])
                 .replace("# SSLStaplingCache shmcb:/path/to/stapling_cache(128000)",
                          f'SSLStaplingCache "shmcb:{work.as_posix()}/stapling(128000)"')
                 .replace("    # SSLUseStapling on", "    SSLUseStapling on"))
    else:
        vhost = f"""<VirtualHost 127.0.0.1:{port}>
    ServerName {HOST}
    SSLEngine on
    SSLCertificateFile {files["chain"]}
    SSLCertificateKeyFile {files["key"]}
    # Typical legacy setup: old protocols on, no TLS 1.3, CBC/RSA key transport preferred,
    # no OCSP stapling, no HSTS.
    SSLProtocol all -TLSv1.3
    SSLCipherSuite {LEGACY_CIPHERS}
    SSLHonorCipherOrder on
</VirtualHost>
"""
    www = (work / "www").as_posix()
    return f"""ServerRoot "{server_root}"
Listen 127.0.0.1:{port}
{loads}
ServerName {HOST}
PidFile "{work.as_posix()}/httpd.pid"
ErrorLog "{work.as_posix()}/error.log"
DocumentRoot "{www}"
<Directory "{www}">
    Require all granted
</Directory>
DirectoryIndex index.html
SSLSessionCache "shmcb:{work.as_posix()}/scache(512000)"
{vhost}"""


def nginx_conf(work, port, files, recommended):
    if recommended:
        server = (ROOT / "reports" / "templates" / "nginx.conf").read_text(encoding="utf-8")
        server = (server.replace("listen 443 ssl;", f"listen 127.0.0.1:{port} ssl;")
                  .replace("server_name example.vn;", f"server_name {HOST};\n    root {(work / 'www').as_posix()};")
                  .replace("/path/to/fullchain.pem", files["chain"]).replace("/path/to/privkey.pem", files["key"])
                  .replace("    # ssl_stapling on;", "    ssl_stapling on;")
                  .replace("    # ssl_stapling_verify on;", "    ssl_stapling_verify on;")
                  .replace("    # ssl_trusted_certificate /path/to/ca-chain.pem;",
                           f"    ssl_trusted_certificate {files['ca']};"))
    else:
        server = f"""server {{
    listen 127.0.0.1:{port} ssl;
    server_name {HOST};
    root {(work / 'www').as_posix()};
    ssl_certificate {files["chain"]};
    ssl_certificate_key {files["key"]};
    # Typical legacy setup: old protocols on, no TLS 1.3, CBC/RSA key transport preferred,
    # no OCSP stapling, no HSTS.
    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
    ssl_ciphers {LEGACY_CIPHERS};
    ssl_prefer_server_ciphers on;
}}
"""
    temps = "\n".join(f"    {name}_temp_path {(work / 'temp' / name).as_posix()};"
                      for name in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi"))
    return f"""worker_processes 1;
pid {(work / 'nginx.pid').as_posix()};
error_log {(work / 'error.log').as_posix()};
events {{ worker_connections 64; }}
http {{
    access_log off;
{temps}
{server}}}
"""


def wait_port(port, seconds=10):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.2)
    return False


def warm_up(port, attempts=4):
    """Let the server fetch its OCSP response before the scan: both servers fetch lazily, and
    Nginx only after a client asks for it (status_request), which Python's ssl never sends."""
    openssl = shutil.which("openssl")
    for _ in range(attempts):
        if openssl:
            run = subprocess.run([openssl, "s_client", "-connect", f"127.0.0.1:{port}", "-servername", HOST,
                                  "-status"], input=b"", capture_output=True, timeout=15)
            if b"OCSP Response Status: successful" in run.stdout:
                return
        time.sleep(1.5)


def run_server(kind, binary, work, port, files, recommended, stapling):
    (work / "www").mkdir(parents=True)
    (work / "www" / "index.html").write_text("ok", encoding="ascii")
    conf = work / ("httpd.conf" if kind == "apache" else "nginx.conf")
    if kind == "apache":
        conf.write_text(apache_conf(binary, work, port, files, recommended), encoding="utf-8")
        test_cmd, start_cmd = [binary, "-f", str(conf), "-t"], [binary, "-f", str(conf)]
    else:
        (work / "logs").mkdir()
        for name in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi"):
            (work / "temp" / name).mkdir(parents=True)
        conf.write_text(nginx_conf(work, port, files, recommended), encoding="utf-8")
        base = [binary, "-p", str(work) + os.sep, "-c", str(conf)]
        test_cmd, start_cmd = base + ["-t"], base
    check = subprocess.run(test_cmd, capture_output=True, text=True, cwd=work)
    if check.returncode:
        raise SystemExit(f"Cấu hình lỗi ({conf}):\n{check.stderr}")
    proc = subprocess.Popen(start_cmd, cwd=work, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        if not wait_port(port):
            raise SystemExit(f"{kind} không mở cổng {port}; xem {work / 'error.log'}")
        if stapling:
            warm_up(port)
        result = native.scan(HOST, {"port": port, "timeout_seconds": 60})
    finally:
        # Both servers spawn child processes on Windows; kill the whole tree.
        subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], capture_output=True)
        proc.wait(timeout=10)
    return evaluate(result["normalized"], "lab", datetime.datetime.now(datetime.timezone.utc))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--server", choices=("apache", "nginx"), default="apache")
    parser.add_argument("--httpd", default="C:/xampp/apache/bin/httpd.exe")
    parser.add_argument("--nginx", default=str(ROOT / ".tmp" / "tools" / "nginx-1.30.8" / "nginx.exe"))
    parser.add_argument("--keep", action="store_true", help="giữ thư mục thử (cấu hình, log) để xem lại")
    args = parser.parse_args(argv)
    binary = args.httpd if args.server == "apache" else args.nginx
    binary = shutil.which(binary) or binary
    if not Path(binary).is_file():
        raise SystemExit(f"Không thấy {args.server}: {binary}")

    # Loopback only, and only for this process: the API/worker keep their guard.
    native.public_ip = lambda ip: ip == "127.0.0.1"
    native.resolve_public = lambda host, port, timeout: [(socket.AF_INET, socket.SOCK_STREAM, 6, "",
                                                          ("127.0.0.1", port))]
    # OpenSSL on Windows cannot open non-ASCII paths, so keep the lab folder under the repo.
    base = ROOT / ".tmp"
    base.mkdir(exist_ok=True)
    folder = Path(tempfile.mkdtemp(prefix=f"{args.server}-lab-", dir=base))
    previous_ca = os.environ.get("SSL_CERT_FILE")
    responder = None
    try:
        ocsp_port = free_port()
        ca, ca_key, leaf = write_pki(folder, f"http://127.0.0.1:{ocsp_port}/")
        responder = start_ocsp(ocsp_port, ca, ca_key, leaf)
        os.environ["SSL_CERT_FILE"] = str(folder / "ca.pem")  # trust the lab CA in this process only
        files = {"chain": (folder / "fullchain.pem").as_posix(), "key": (folder / "key.pem").as_posix(),
                 "ca": (folder / "ca.pem").as_posix()}
        results = {}
        for name, recommended in (("legacy", False), ("recommended", True)):
            results[name] = run_server(args.server, binary, folder / name, free_port(), files,
                                       recommended, stapling=recommended)
    finally:
        if responder:
            responder.shutdown()
        if previous_ca is None:
            os.environ.pop("SSL_CERT_FILE", None)
        else:
            os.environ["SSL_CERT_FILE"] = previous_ca
        if args.keep:
            print(f"Giữ thư mục thử: {folder}")
        else:
            shutil.rmtree(folder, ignore_errors=True)

    before = {f["rule_id"]: f["status"] for f in results["legacy"]["findings"]}
    after = {f["rule_id"]: f["status"] for f in results["recommended"]["findings"]}
    print(f"{args.server}: điểm rủi ro trước {results['legacy']['risk_score']} "
          f"-> sau {results['recommended']['risk_score']}")
    for label, data in (("Trước", before), ("Sau", after)):
        counts = {s: sum(v == s for v in data.values()) for s in ("fail", "pass", "unknown")}
        print(f"{label}: {counts}")
    print("\n| Quy tắc | Trước | Sau |\n|---|---|---|")
    for rule in sorted(before):
        if before[rule] != after.get(rule):
            print(f"| {rule} | {before[rule]} | {after.get(rule)} |")
    still = sorted(rule for rule, status in after.items() if status == "fail")
    print("\nVẫn không đạt sau khi sửa:", ", ".join(still) or "không có")
    return before, after


if __name__ == "__main__":
    main()

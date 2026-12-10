"""Offline synthetic observation; never presented as a live measurement."""
from datetime import datetime, timezone


def scan(host, config):
    timestamp = datetime.now(timezone.utc)
    return {"endpoint": {"hostname": host, "ip": "192.0.2.1", "port": config["port"],
                         "sni": host, "scope": "synthetic_demo"},
            "status": "partial", "tool_name": "demo-fixture", "tool_version": "synthetic-2",
            "parameters": {**config, "mode": "demo"}, "started_at": timestamp, "finished_at": timestamp,
            "raw": {"synthetic": True, "description": "Offline fixture, no network request"},
            "normalized": {"negotiated_version": "TLSv1.3", "negotiated_cipher": "TLS_AES_128_GCM_SHA256",
                           "negotiated_cipher_id": 0x1301, "key_exchange": None,
                           "supported_versions": {"TLSv1.3": True, "TLSv1.2": True, "TLSv1.1": None, "TLSv1": True},
                           "supported_ciphers": None, "alpn": "h2", "cdn": "unknown",
                           "certificate_verified": True, "certificate": {"issuer": "Synthetic Demo CA"},
                           "observation_fields": {
                               "accepts_ssl": False,
                               "accepts_null_or_anon": False,
                               "certificate_version": 3,
                               "certificate_aia_ocsp_present": False,
                               "certificate_san_present": True,
                               "early_data_accepted": None,
                           },
                           "http": {"status_code": 200, "hsts": [], "headers": [], "redirect_followed": False,
                                    "certificate_verified": True}},
            "error": {"code": "synthetic_data", "message": "Dữ liệu minh họa, không phải phép đo thực"}}

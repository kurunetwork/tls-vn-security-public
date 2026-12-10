"""Download the pinned NIST/BSI source PDFs when they are missing, and refuse any file whose SHA-256 differs.

The BSI PDF carries no redistribution licence, so a public copy of this repository ships the hash, not the file.
Run: python -m standards.fetch_sources
"""
import hashlib
import json
import sys
import urllib.request

from standards.evaluate import BASE

PACKS = ('nist-2019', 'bsi-2026')


def fetch(name, opener=urllib.request.urlopen):
    source = json.loads((BASE / f'{name}.json').read_text(encoding='utf-8'))['source']
    path = BASE / source['file']
    if path.exists():
        data = path.read_bytes()
    else:
        # Some publisher CDNs answer 403 to Python's default User-Agent.
        request = urllib.request.Request(source['url'], headers={'User-Agent': 'Mozilla/5.0 (tls-vn-security fetch_sources)'})
        with opener(request, timeout=60) as response:
            data = response.read()
    digest = hashlib.sha256(data).hexdigest()
    if digest != source['sha256']:
        raise ValueError(f'{name}: SHA-256 {digest} != pinned {source["sha256"]}; '
                         f'the publisher may have replaced the file. Download the pinned edition by hand into {path}.')
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    return path


def main():
    for name in PACKS:
        print(fetch(name))


if __name__ == '__main__':
    sys.exit(main())

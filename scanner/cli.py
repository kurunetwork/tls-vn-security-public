import json
import sys

from scanner import demo, native


def main():
    payload = json.load(sys.stdin)
    adapter = {"demo": demo.scan, "live": native.scan}[payload["mode"]]
    result = adapter(payload["host"], payload["config"])
    print(json.dumps(result, default=lambda value: value.isoformat()))


if __name__ == "__main__":
    main()

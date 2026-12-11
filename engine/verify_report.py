"""Re-evaluate a JSON job report offline using the installed ruleset."""
import argparse
import json
import sys
from pathlib import Path

from rules.engine import RULESET_VERSION, evaluate


def compare_result(result, saved):
    expected = evaluate(result["normalized"], result["id"], result["finished_at"])
    differences = [field for field in ("risk_score", "coverage") if saved[field] != expected[field]]
    reported = {item["rule_id"]: item["status"] for item in saved["findings"]}
    if len(reported) != len(saved["findings"]):
        differences.append("trùng rule_id")
    computed = {item["rule_id"]: item["status"] for item in expected["findings"]}
    differences.extend(rule_id for rule_id in sorted(computed.keys() | reported.keys())
                       if rule_id not in reported or rule_id not in computed
                       or reported[rule_id] != computed[rule_id])
    return differences


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    args = parser.parse_args(argv)
    try:
        results = json.loads(args.report.read_text(encoding="utf-8"))["results"]
        if not isinstance(results, list):
            raise ValueError("results phải là danh sách")
    except (OSError, ValueError, TypeError, KeyError) as exc:
        print(f"LỆCH báo cáo ({exc})", file=sys.stderr)
        return 1

    exit_code = 0
    for index, result in enumerate(results, 1):
        label = f"#{index}"
        try:
            label = result["id"]
            # The API serializes evaluations newest first (created_at DESC, id DESC).
            saved = result["evaluations"][0]
            version = saved["ruleset_version"]
            if version != RULESET_VERSION:
                print(f"LỆCH {label} (không thể đối chiếu ruleset_version {version!r} với {RULESET_VERSION!r})")
                exit_code = 2
                continue
            differences = compare_result(result, saved)
        except (AttributeError, IndexError, KeyError, TypeError, ValueError) as exc:
            differences = [f"thiếu hoặc sai dữ liệu đối chiếu ({exc})"]
        if differences:
            print(f"LỆCH {label} ({', '.join(differences)})")
            exit_code = max(exit_code, 1)
        else:
            print(f"KHỚP {label}")
    return exit_code


if __name__ == "__main__":
    sys.exit(main())

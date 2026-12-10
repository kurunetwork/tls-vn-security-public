"""Gom các bản trích độc lập theo (tài liệu, mục) để đối soát.

Chạy: python docs/research/compare.py > docs/research/extractions/comparison.md
Chỉ đọc các file trong extractions/; không gọi mạng.
"""
import collections
import json
import pathlib
import re

HERE = pathlib.Path(__file__).parent / "extractions"
SOURCES = {
    "claude": "claude.jsonl",
    "codex": "codex.raw.md",
    "antigravity": "antigravity.raw.md",
    "opencode": "opencode.raw.md",
}


def load(path):
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line.startswith('{"std"') or line.startswith('{ "std"'):
            rows.append(json.loads(line))
    return rows


def section_key(row):
    sec = re.sub(r"\s*\(.*", "", str(row["section"])).strip()
    return row["std"].upper(), sec


def sort_key(key):
    std, sec = key
    parts = re.findall(r"\d+|[A-Za-z]+", sec)
    return std, [p.zfill(4) if p.isdigit() else p for p in parts]


def main():
    data = {}
    for agent, name in SOURCES.items():
        path = HERE / name
        data[agent] = load(path) if path.exists() else None

    by_key = collections.defaultdict(lambda: collections.defaultdict(list))
    for agent, rows in data.items():
        for row in rows or []:
            by_key[section_key(row)][agent].append(row)

    agents = [a for a, rows in data.items() if rows is not None]
    print("# So sánh bản trích theo mục\n")
    print("Agent có dữ liệu: " + ", ".join(f"{a} ({len(data[a])})" for a in agents) + "\n")
    print("| Tài liệu | Mục | " + " | ".join(agents) + " | Số agent |")
    print("|---|---|" + "---|" * len(agents) + "---|")
    for key in sorted(by_key, key=sort_key):
        cells = []
        for agent in agents:
            rows = by_key[key].get(agent, [])
            levels = sorted({str(r["level"]).split(" (")[0] for r in rows})
            cells.append("<br>".join(levels).replace("|", "/") if rows else "—")
        count = sum(1 for a in agents if by_key[key].get(a))
        print(f"| {key[0]} | {key[1]} | " + " | ".join(cells) + f" | {count}/{len(agents)} |")


if __name__ == "__main__":
    main()

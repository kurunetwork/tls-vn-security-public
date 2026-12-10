"""Create a source bundle for Docker/local use, excluding credentials and runtime data."""
import zipfile
from pathlib import Path


def main():
    root = Path(__file__).resolve().parent.parent
    output = root / "dist/tls-vn-security-prototype.zip"
    output.parent.mkdir(exist_ok=True)
    files = [root / name for name in ("README.md", "pyproject.toml", "requirements.lock", "Dockerfile",
                                      "compose.yaml", ".dockerignore", ".env.example", ".gitignore", "LICENSE", "NOTICE")]
    for directory in ("backend", "scanner", "rules", "reports", "dashboard", "docs", "tests", "scripts", ".github",
                      "standards", "engine", ".streamlit"):
        files.extend(path for path in (root / directory).rglob("*") if path.is_file()
                     and "__pycache__" not in path.parts and path.suffix not in {".pyc", ".pyo"})
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(set(files)):
            archive.write(path, "tls-vn-security/" + path.relative_to(root).as_posix())
    with zipfile.ZipFile(output) as archive:
        assert archive.testzip() is None
        assert "tls-vn-security/compose.yaml" in archive.namelist()
    print(output)


if __name__ == "__main__":
    main()

"""Repository traversal, file filtering, context classification, and scanner orchestration."""

from __future__ import annotations

import os
from collections.abc import Iterator, Sequence
from pathlib import Path

from pqcscan.models import FileContext, Finding, Rule
from pqcscan.rules import load_rules
from pqcscan.scanners.cert_scanner import is_cert_or_key_file, scan_cert_file
from pqcscan.scanners.regex_scanner import matches_file_globs, scan_content_with_rules

MAX_FILE_SIZE_BYTES = 1_048_576  # 1 MB

SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        "node_modules",
        "venv",
        ".venv",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".tox",
        "dist",
        "build",
    }
)

BINARY_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".ico",
        ".bmp",
        ".pdf",
        ".zip",
        ".tar",
        ".gz",
        ".bz2",
        ".xz",
        ".7z",
        ".exe",
        ".dll",
        ".so",
        ".dylib",
        ".bin",
        ".pyc",
        ".pyo",
        ".whl",
        ".class",
        ".jar",
        ".war",
        ".wasm",
        ".woff",
        ".woff2",
        ".ttf",
        ".otf",
        ".mp3",
        ".mp4",
        ".mov",
        ".sqlite",
        ".db",
    }
)

CERT_EXTENSIONS: frozenset[str] = frozenset(
    {".pem", ".crt", ".cer", ".der", ".p12", ".pfx", ".jks", ".pub"}
)

CONFIG_EXTENSIONS: frozenset[str] = frozenset(
    {".conf", ".cfg", ".ini", ".yaml", ".yml", ".json", ".toml", ".xml", ".properties", ".env"}
)

CONFIG_FILENAMES: frozenset[str] = frozenset({"sshd_config", "nginx.conf"})

TEST_DIR_NAMES: frozenset[str] = frozenset({"test", "tests", "__tests__", "spec", "specs"})


def detect_file_context(path: Path | str) -> FileContext:
    """Infer FileContext (source, config, test, cert) from the file path."""
    p = Path(path)
    parts_lower = {part.lower() for part in p.parts[:-1]}
    name_lower = p.name.lower()
    suffix_lower = p.suffix.lower()

    if (
        parts_lower & TEST_DIR_NAMES
        or name_lower.startswith("test_")
        or name_lower.endswith(
            (
                "_test.py",
                "_test.go",
                ".test.js",
                ".test.ts",
                ".spec.js",
                ".spec.ts",
                "test.java",
                "tests.java",
            )
        )
    ):
        return FileContext.TEST

    if suffix_lower in CERT_EXTENSIONS:
        return FileContext.CERT

    if (
        suffix_lower in CONFIG_EXTENSIONS
        or name_lower in CONFIG_FILENAMES
        or "sshd_config" in name_lower
        or "nginx" in name_lower and suffix_lower == ".conf"
    ):
        return FileContext.CONFIG

    return FileContext.SOURCE


def is_binary_file(path: Path, sample_size: int = 8192) -> bool:
    """Return True if the file extension or initial bytes indicate binary content."""
    if path.suffix.lower() in BINARY_EXTENSIONS:
        return True
    try:
        with path.open("rb") as fh:
            chunk = fh.read(sample_size)
    except OSError:
        return True

    if b"\x00" in chunk:
        return True
    try:
        chunk.decode("utf-8")
    except UnicodeDecodeError as exc:
        if exc.reason == "unexpected end of data" and exc.end == len(chunk):
            return False
        return True
    return False


def _is_skipped_path(path: Path) -> bool:
    return any(part in SKIP_DIRS for part in path.parts)


def _iter_candidate_files(
    target: Path,
    max_bytes: int = MAX_FILE_SIZE_BYTES,
) -> Iterator[Path]:
    """Yield regular files under target respecting skip dirs and max size."""
    if target.is_file():
        if _is_skipped_path(target):
            return
        try:
            if target.stat().st_size > max_bytes:
                return
        except OSError:
            return
        yield target
        return

    if not target.is_dir():
        return

    for root_str, dirnames, filenames in os.walk(target):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        root_path = Path(root_str)
        for fname in sorted(filenames):
            file_path = root_path / fname
            if file_path.is_symlink():
                continue
            try:
                if file_path.stat().st_size > max_bytes:
                    continue
            except OSError:
                continue
            yield file_path


def iter_scannable_files(
    target: Path,
    max_bytes: int = MAX_FILE_SIZE_BYTES,
) -> Iterator[Path]:
    """Yield regular, non-binary text files under target respecting skip dirs and max size."""
    for file_path in _iter_candidate_files(target, max_bytes=max_bytes):
        if not is_cert_or_key_file(file_path) and not is_binary_file(file_path):
            yield file_path


def scan_repository(
    target: Path | str,
    rules: Sequence[Rule] | None = None,
    max_bytes: int = MAX_FILE_SIZE_BYTES,
    exclude_globs: Sequence[str] | None = None,
) -> list[Finding]:
    """Scan a file or repository directory and return sorted cryptographic findings."""
    target_path = Path(target)
    if not target_path.exists():
        raise FileNotFoundError(f"Scan target does not exist: {target_path}")

    active_rules = list(rules) if rules is not None else load_rules()
    excludes = tuple(exclude_globs) if exclude_globs else ()
    findings: list[Finding] = []
    base_dir = target_path.parent if target_path.is_file() else target_path

    for file_path in _iter_candidate_files(target_path, max_bytes=max_bytes):
        rel_path = file_path.relative_to(base_dir).as_posix()

        if excludes and matches_file_globs(rel_path, file_path.name, excludes):
            continue

        if is_cert_or_key_file(file_path):
            findings.extend(scan_cert_file(file_path, rel_path=rel_path))
            continue

        if is_binary_file(file_path):
            continue

        try:
            content = file_path.read_text(encoding="utf-8", errors="strict")
        except (OSError, UnicodeDecodeError):
            continue

        file_context = detect_file_context(rel_path)
        findings.extend(scan_content_with_rules(content, rel_path, file_context, active_rules))

    findings.sort(key=lambda f: (f.file, f.line, f.rule_id))
    return findings


__all__ = [
    "BINARY_EXTENSIONS",
    "CERT_EXTENSIONS",
    "CONFIG_EXTENSIONS",
    "MAX_FILE_SIZE_BYTES",
    "SKIP_DIRS",
    "detect_file_context",
    "is_binary_file",
    "iter_scannable_files",
    "scan_cert_file",
    "scan_content_with_rules",
    "scan_repository",
]

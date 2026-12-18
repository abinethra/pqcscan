"""Tests for whole-file regex scanning, filtering, context detection, and false-positive handling."""

from __future__ import annotations

from pathlib import Path

import pytest

from pqcscan.models import Confidence, FileContext, Purpose, QuantumStatus
from pqcscan.rules import load_rules
from pqcscan.scanners import (
    MAX_FILE_SIZE_BYTES,
    detect_file_context,
    scan_repository,
)


def test_multiline_match_and_exact_line_number_from_offset(tmp_path: Path) -> None:
    py_file = tmp_path / "service.py"
    py_file.write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "\n"
        "def make_key():\n"
        "    return rsa.generate_private_key(\n"
        "        public_exponent=65537,\n"
        "        key_size=4096,\n"
        "    )\n",
        encoding="utf-8",
    )

    findings = scan_repository(tmp_path)
    assert len(findings) == 1
    f = findings[0]
    assert f.rule_id == "PY-CRYPTOGRAPHY-RSA"
    assert f.line == 4
    assert f.algorithm == "RSA"
    assert f.key_size == 4096
    assert f.purpose is Purpose.SIGNATURE
    assert f.confidence is Confidence.HIGH
    assert f.file_context is FileContext.SOURCE


def test_named_groups_alg_key_size_and_curve(tmp_path: Path) -> None:
    (tmp_path / "keys.js").write_text(
        "const { generateKeyPairSync } = require('crypto');\n"
        "generateKeyPairSync('ed25519');\n"
        "generateKeyPairSync('x25519');\n",
        encoding="utf-8",
    )
    (tmp_path / "Keys.java").write_text(
        'KeyPairGenerator.getInstance("DiffieHellman");\n',
        encoding="utf-8",
    )
    (tmp_path / "ecc.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import ec\n"
        "ec.generate_private_key(ec.SECP384R1())\n",
        encoding="utf-8",
    )

    findings = scan_repository(tmp_path)
    by_alg = {(f.file, f.algorithm): f for f in findings}

    ed = by_alg[("keys.js", "Ed25519")]
    assert ed.purpose is Purpose.SIGNATURE

    x25519 = by_alg[("keys.js", "X25519")]
    assert x25519.purpose is Purpose.KEY_EXCHANGE

    dh = by_alg[("Keys.java", "DH")]
    assert dh.purpose is Purpose.KEY_EXCHANGE

    ec = by_alg[("ecc.py", "ECDSA")]
    assert ec.key_size == 384


def test_skips_ignored_dirs_binaries_and_large_files(tmp_path: Path) -> None:
    for skip_dir in (".git", "node_modules", "venv", "__pycache__"):
        d = tmp_path / skip_dir
        d.mkdir()
        (d / "bad.py").write_text(
            "rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
            encoding="utf-8",
        )

    # Binary file containing null byte
    (tmp_path / "blob.py").write_bytes(
        b"\x00\x01rsa.generate_private_key(public_exponent=65537, key_size=2048)"
    )

    # File over 1 MB
    oversized = tmp_path / "huge.py"
    padding = "# padding\n" * ((MAX_FILE_SIZE_BYTES // 10) + 10)
    oversized.write_text(
        padding + "rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
        encoding="utf-8",
    )
    assert oversized.stat().st_size > MAX_FILE_SIZE_BYTES

    assert scan_repository(tmp_path) == []


def test_pqc_ignore_and_comment_confidence_downgrade(tmp_path: Path) -> None:
    (tmp_path / "ignored.py").write_text(
        "rsa.generate_private_key(public_exponent=65537, key_size=2048)  # pqc-ignore\n"
        "# pqc-ignore: PY-CRYPTOGRAPHY-EC\n"
        "ec.generate_private_key(ec.SECP256R1())\n",
        encoding="utf-8",
    )
    (tmp_path / "commented.py").write_text(
        "# rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
        encoding="utf-8",
    )
    (tmp_path / "commented.js").write_text(
        "// generateKeyPairSync('ed25519');\n"
        "/* generateKeyPairSync('x25519'); */\n",
        encoding="utf-8",
    )

    findings = scan_repository(tmp_path)
    assert all(f.file != "ignored.py" for f in findings)
    assert len(findings) == 3
    assert all(f.confidence is Confidence.LOW for f in findings)


def test_pycryptodome_requires_crypto_import(tmp_path: Path) -> None:
    no_import = tmp_path / "custom_rsa.py"
    no_import.write_text("RSA.generate(2048)\n", encoding="utf-8")
    assert scan_repository(no_import) == []

    with_import = tmp_path / "real_pycryptodome.py"
    with_import.write_text(
        "from Cryptodome.PublicKey import RSA, ECC\n"
        "key = RSA.generate(2048)\n"
        "ec_key = ECC.generate(curve='P-256')\n",
        encoding="utf-8",
    )
    findings = scan_repository(with_import)
    assert len(findings) == 2
    by_rule = {f.rule_id: f for f in findings}
    assert by_rule["PY-PYCRYPTODOME-RSA"].key_size == 2048
    assert by_rule["PY-PYCRYPTODOME-ECC"].key_size == 256


def test_false_positive_cases_and_nginx_tls13(tmp_path: Path) -> None:
    (tmp_path / "notes.py").write_text(
        "# we don't use RSA anywhere in this service\n"
        '"""we don\'t use RSA or ECDSA here either"""\n',
        encoding="utf-8",
    )
    (tmp_path / "nginx.conf").write_text(
        "ssl_protocols TLSv1.3;\n"
        "ssl_ecdh_curve X25519MLKEM768;\n",
        encoding="utf-8",
    )

    findings = scan_repository(tmp_path)
    # No RSA/legacy TLS false positives; only the positive hybrid X25519MLKEM768 finding
    assert len(findings) == 1
    assert findings[0].rule_id == "HYBRID-X25519MLKEM768"
    assert findings[0].status is QuantumStatus.HYBRID

    # Legacy TLS 1.2 is reported as INFO hygiene finding
    (tmp_path / "legacy.nginx.conf").write_text(
        "ssl_protocols TLSv1.2 TLSv1.3;\n",
        encoding="utf-8",
    )
    legacy_findings = scan_repository(tmp_path / "legacy.nginx.conf")
    assert len(legacy_findings) == 1
    assert legacy_findings[0].rule_id == "NGINX-SSL-PROTOCOLS"
    assert legacy_findings[0].status is QuantumStatus.INFO


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("src/auth/jwt.py", FileContext.SOURCE),
        ("deploy/nginx.conf", FileContext.CONFIG),
        ("ssh/sshd_config", FileContext.CONFIG),
        ("config/settings.yaml", FileContext.CONFIG),
        ("tests/test_crypto.py", FileContext.TEST),
        ("src/auth/keys.test.ts", FileContext.TEST),
        ("certs/server.pem", FileContext.CERT),
    ],
)
def test_detect_file_context_from_path(path: str, expected: FileContext) -> None:
    assert detect_file_context(path) is expected


def test_rules_can_be_passed_explicitly(tmp_path: Path) -> None:
    rules = [r for r in load_rules() if r.id == "JWT-ASYM"]
    cfg = tmp_path / "jwk.json"
    cfg.write_text('{"alg": "PS384"}\n', encoding="utf-8")

    findings = scan_repository(tmp_path, rules=rules)
    assert len(findings) == 1
    assert findings[0].algorithm == "RSA-PSS"
    assert findings[0].file_context is FileContext.CONFIG
    assert findings[0].key_size is None

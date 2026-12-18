"""Tests for X.509 certificate scanning, private key filename flagging, and malformed cert handling."""

from __future__ import annotations

import datetime as dt
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID

from pqcscan.models import Confidence, FileContext, Purpose, QuantumStatus
from pqcscan.scanners import scan_repository
from pqcscan.scanners.cert_scanner import is_private_key_filename, scan_cert_file


def _make_cert(
    private_key: rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey | ed25519.Ed25519PrivateKey,
    common_name: str,
) -> x509.Certificate:
    now = dt.datetime.now(dt.timezone.utc)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "XX"),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )
    sig_hash = None if isinstance(private_key, ed25519.Ed25519PrivateKey) else hashes.SHA256()
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=7))
        .sign(private_key=private_key, algorithm=sig_hash)
    )


def test_parse_pem_and_crt_rsa_ecdsa_ed25519_certs(tmp_path: Path) -> None:
    rsa_cert = _make_cert(rsa.generate_private_key(65537, 2048), "rsa.example.invalid")
    ec_cert = _make_cert(ec.generate_private_key(ec.SECP256R1()), "ec.example.invalid")
    ed_cert = _make_cert(ed25519.Ed25519PrivateKey.generate(), "ed.example.invalid")

    rsa_pem = tmp_path / "rsa.pem"
    rsa_pem.write_bytes(rsa_cert.public_bytes(serialization.Encoding.PEM))

    ec_crt = tmp_path / "ec.crt"
    ec_crt.write_bytes(ec_cert.public_bytes(serialization.Encoding.PEM))

    ed_pem = tmp_path / "ed.pem"
    ed_pem.write_bytes(ed_cert.public_bytes(serialization.Encoding.PEM))

    rsa_findings = scan_cert_file(rsa_pem, rel_path="certs/rsa.pem")
    assert len(rsa_findings) == 1
    rf = rsa_findings[0]
    assert rf.rule_id == "CERT-X509-RSA"
    assert rf.algorithm == "RSA"
    assert rf.key_size == 2048
    assert rf.purpose is Purpose.SIGNATURE
    assert rf.file_context is FileContext.CERT
    assert rf.status is QuantumStatus.SHOR_BROKEN
    assert rf.confidence is Confidence.HIGH
    assert "sha256WithRSAEncryption" in rf.snippet

    ec_findings = scan_cert_file(ec_crt, rel_path="certs/ec.crt")
    assert len(ec_findings) == 1
    ef = ec_findings[0]
    assert ef.rule_id == "CERT-X509-ECDSA"
    assert ef.algorithm == "ECDSA"
    assert ef.key_size == 256
    assert ef.purpose is Purpose.SIGNATURE
    assert ef.file_context is FileContext.CERT
    assert "secp256r1" in ef.snippet
    assert "ecdsa-with-SHA256" in ef.snippet

    ed_findings = scan_cert_file(ed_pem, rel_path="certs/ed.pem")
    assert len(ed_findings) == 1
    assert ed_findings[0].algorithm == "Ed25519"
    assert ed_findings[0].key_size == 256
    assert ed_findings[0].purpose is Purpose.SIGNATURE


def test_parse_der_and_cer_via_scan_repository(tmp_path: Path) -> None:
    rsa_cert = _make_cert(rsa.generate_private_key(65537, 4096), "der.example.invalid")
    der_bytes = rsa_cert.public_bytes(serialization.Encoding.DER)

    (tmp_path / "ca.der").write_bytes(der_bytes)
    (tmp_path / "leaf.cer").write_bytes(der_bytes)

    findings = scan_repository(tmp_path, rules=[])
    assert len(findings) == 2
    assert {f.file for f in findings} == {"ca.der", "leaf.cer"}
    for f in findings:
        assert f.algorithm == "RSA"
        assert f.key_size == 4096
        assert f.purpose is Purpose.SIGNATURE
        assert f.file_context is FileContext.CERT


def test_pem_bundle_line_numbers(tmp_path: Path) -> None:
    c1 = _make_cert(rsa.generate_private_key(65537, 2048), "one.example.invalid")
    c2 = _make_cert(ec.generate_private_key(ec.SECP384R1()), "two.example.invalid")
    b1 = c1.public_bytes(serialization.Encoding.PEM)
    b2 = c2.public_bytes(serialization.Encoding.PEM)

    bundle = tmp_path / "bundle.pem"
    bundle.write_bytes(b1 + b2)

    findings = scan_cert_file(bundle, rel_path="bundle.pem")
    assert len(findings) == 2
    assert findings[0].line == 1
    assert findings[0].algorithm == "RSA"
    assert findings[1].line == b1.count(b"\n") + 1
    assert findings[1].algorithm == "ECDSA"
    assert findings[1].key_size == 384


def test_private_key_files_flagged_by_name_and_never_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key_files = [
        tmp_path / "server.key",
        tmp_path / "privkey.pem",
        tmp_path / "id_rsa",
        tmp_path / "keystore.p12",
    ]
    secret_marker = "DO_NOT_EVER_READ_THIS_KEY_MATERIAL"
    for kf in key_files:
        kf.write_text(f"-----BEGIN PRIVATE KEY-----\n{secret_marker}\n", encoding="utf-8")

    # Ensure public_key.pem is NOT flagged as a private key
    assert is_private_key_filename(tmp_path / "public_key.pem") is False

    orig_read_bytes = Path.read_bytes

    def guarded_read_bytes(self: Path) -> bytes:
        if is_private_key_filename(self):
            raise AssertionError(f"Private key file must never be read: {self}")
        return orig_read_bytes(self)

    monkeypatch.setattr(Path, "read_bytes", guarded_read_bytes)

    findings = scan_repository(tmp_path, rules=[])
    assert len(findings) == len(key_files)
    for f in findings:
        assert f.rule_id == "CERT-PRIVATE-KEY-FILE"
        assert f.purpose is Purpose.SIGNATURE
        assert f.file_context is FileContext.CERT
        assert secret_marker not in f.snippet
        assert Path(f.file).name in f.snippet


def test_malformed_cert_files_do_not_crash(tmp_path: Path) -> None:
    (tmp_path / "empty.pem").write_bytes(b"")
    (tmp_path / "garbage.der").write_bytes(b"\x30\x82\xff\x00not-asn1-garbage")
    (tmp_path / "broken.crt").write_text(
        "-----BEGIN CERTIFICATE-----\nNOTVALIDBASE64!!!\n-----END CERTIFICATE-----\n",
        encoding="utf-8",
    )
    (tmp_path / "truncated.cer").write_bytes(b"-----BEGIN CERTIFICATE-----\nMII=")

    assert scan_repository(tmp_path, rules=[]) == []

"""X.509 certificate scanner using cryptography.x509 and filename-only private key flagging."""

from __future__ import annotations

import re
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa, x448, x25519

from pqcscan.models import Confidence, FileContext, Finding, Purpose, QuantumStatus, Severity

CERT_FILE_EXTENSIONS: frozenset[str] = frozenset({".pem", ".crt", ".cer", ".der"})

PRIVATE_KEY_EXTENSIONS: frozenset[str] = frozenset({".key", ".p12", ".pfx", ".jks"})

PRIVATE_KEY_EXACT_NAMES: frozenset[str] = frozenset(
    {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "id_ed448", "privkey.pem", "private.pem"}
)

PRIVATE_KEY_NAME_RE = re.compile(
    r"(?:^|[_-])(?:priv(?:ate)?[_-]?key|keypair|key|id_(?:rsa|dsa|ecdsa|ed25519|ed448))(?:\.pem)?$",
    re.IGNORECASE,
)

PEM_CERT_BEGIN_RE = re.compile(rb"-----BEGIN CERTIFICATE-----")
PEM_PRIVATE_KEY_HEADER_RE = re.compile(rb"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")


def is_private_key_filename(path: Path | str) -> bool:
    """Return True when the filename suggests private key material (never open or read)."""
    name = Path(path).name
    name_lower = name.lower()
    suffix_lower = Path(path).suffix.lower()

    if suffix_lower in {".pub", ".crt", ".cer", ".der"}:
        return False
    if suffix_lower in PRIVATE_KEY_EXTENSIONS:
        return True
    if "public" in name_lower or "pubkey" in name_lower:
        return False
    if name_lower in PRIVATE_KEY_EXACT_NAMES:
        return True
    if suffix_lower == ".pem" and PRIVATE_KEY_NAME_RE.search(name_lower):
        return True
    return False


def is_cert_file(path: Path | str) -> bool:
    """Return True if path has a certificate extension (.pem, .crt, .cer, .der) and is not a key file."""
    p = Path(path)
    return p.suffix.lower() in CERT_FILE_EXTENSIONS and not is_private_key_filename(p)


def is_cert_or_key_file(path: Path | str) -> bool:
    """Return True if path should be routed to cert_scanner."""
    return is_private_key_filename(path) or is_cert_file(path)


def _signature_algorithm_name(cert: x509.Certificate) -> str:
    oid = cert.signature_algorithm_oid
    name = getattr(oid, "_name", None)
    if isinstance(name, str) and name and name != "Unknown OID":
        return name
    return oid.dotted_string


def _inspect_public_key(
    cert: x509.Certificate,
) -> tuple[str, str, int | None, QuantumStatus, Severity, str, int, str]:
    """Return (rule_id, algorithm, key_size, status, severity, remediation, nist_level, detail)."""
    pub = cert.public_key()

    if isinstance(pub, rsa.RSAPublicKey):
        bits = pub.key_size
        return (
            "CERT-X509-RSA",
            "RSA",
            bits,
            QuantumStatus.SHOR_BROKEN,
            Severity.HIGH,
            "Replace RSA certificate with ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) when supported by PKI",
            3,
            f"RSA ({bits}-bit)",
        )

    if isinstance(pub, ec.EllipticCurvePublicKey):
        curve_name = pub.curve.name
        bits = pub.curve.key_size
        return (
            "CERT-X509-ECDSA",
            "ECDSA",
            bits,
            QuantumStatus.SHOR_BROKEN,
            Severity.HIGH,
            "Replace ECDSA certificate with ML-DSA-65 (FIPS 204) or hybrid PQC certificate",
            3,
            f"ECDSA (curve={curve_name}, {bits}-bit)",
        )

    if isinstance(pub, dsa.DSAPublicKey):
        bits = pub.key_size
        return (
            "CERT-X509-DSA",
            "DSA",
            bits,
            QuantumStatus.SHOR_BROKEN,
            Severity.HIGH,
            "Replace DSA certificate with ML-DSA-65 (FIPS 204)",
            3,
            f"DSA ({bits}-bit)",
        )

    if isinstance(pub, ed25519.Ed25519PublicKey):
        return (
            "CERT-X509-ED25519",
            "Ed25519",
            256,
            QuantumStatus.SHOR_BROKEN,
            Severity.HIGH,
            "Replace Ed25519 certificate with ML-DSA-65 (FIPS 204)",
            3,
            "Ed25519 (256-bit)",
        )

    if isinstance(pub, ed448.Ed448PublicKey):
        return (
            "CERT-X509-ED448",
            "Ed448",
            448,
            QuantumStatus.SHOR_BROKEN,
            Severity.HIGH,
            "Replace Ed448 certificate with ML-DSA-87 (FIPS 204)",
            5,
            "Ed448 (448-bit)",
        )

    if isinstance(pub, x25519.X25519PublicKey):
        return (
            "CERT-X509-X25519",
            "X25519",
            256,
            QuantumStatus.SHOR_BROKEN,
            Severity.HIGH,
            "Replace X25519 certificate with ML-KEM-768 (FIPS 203)",
            3,
            "X25519 (256-bit)",
        )

    if isinstance(pub, x448.X448PublicKey):
        return (
            "CERT-X509-X448",
            "X448",
            448,
            QuantumStatus.SHOR_BROKEN,
            Severity.HIGH,
            "Replace X448 certificate with ML-KEM-1024 (FIPS 203)",
            5,
            "X448 (448-bit)",
        )

    pub_type = type(pub).__name__
    return (
        "CERT-X509-UNKNOWN",
        pub_type,
        None,
        QuantumStatus.INFO,
        Severity.INFO,
        "Verify certificate public key algorithm against NIST PQC standards",
        3,
        pub_type,
    )


def _private_key_filename_finding(rel_path: str) -> Finding:
    """Create a Finding flagging a private key file purely by filename without reading it."""
    filename = Path(rel_path).name
    return Finding(
        rule_id="CERT-PRIVATE-KEY-FILE",
        file=rel_path,
        line=1,
        snippet=f"Private key file detected by name: {filename}",
        algorithm="PrivateKey",
        key_size=None,
        purpose=Purpose.SIGNATURE,
        status=QuantumStatus.INFO,
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        file_context=FileContext.CERT,
        nist_level=3,
        remediation="Audit key algorithm offline and plan rotation to PQC-capable key pair; keep private keys out of repositories",
        score=0,
        score_breakdown={},
    )


def _pem_cert_line_numbers(data: bytes) -> list[int]:
    """Return 1-based line numbers for each BEGIN CERTIFICATE header in PEM bytes."""
    return [
        data.count(b"\n", 0, match.start()) + 1
        for match in PEM_CERT_BEGIN_RE.finditer(data)
    ]


def _parse_certificates(data: bytes, suffix: str) -> list[tuple[int, x509.Certificate]]:
    """Parse PEM or DER X.509 certificates without raising on malformed data."""
    certs_with_lines: list[tuple[int, x509.Certificate]] = []

    if PEM_CERT_BEGIN_RE.search(data):
        try:
            certs = x509.load_pem_x509_certificates(data)
        except (ValueError, TypeError, UnsupportedAlgorithm):
            return []
        line_nums = _pem_cert_line_numbers(data)
        for idx, cert in enumerate(certs):
            line = line_nums[idx] if idx < len(line_nums) else 1
            certs_with_lines.append((line, cert))
        return certs_with_lines

    if suffix == ".der" or not data.lstrip().startswith(b"-----"):
        try:
            cert = x509.load_der_x509_certificate(data)
            return [(1, cert)]
        except (ValueError, TypeError, UnsupportedAlgorithm):
            return []

    return []


def scan_cert_file(path: Path | str, rel_path: str | None = None) -> list[Finding]:
    """Scan a certificate or private-key path and return X.509 Findings.

    Private key files are flagged strictly by filename and never opened or read.
    Malformed certificate files return an empty list without crashing.
    """
    file_path = Path(path)
    display_path = rel_path if rel_path is not None else file_path.as_posix()

    if is_private_key_filename(file_path):
        return [_private_key_filename_finding(display_path)]

    suffix = file_path.suffix.lower()
    if suffix not in CERT_FILE_EXTENSIONS:
        return []

    try:
        data = file_path.read_bytes()
    except OSError:
        return []

    if not data:
        return []

    has_cert_block = bool(PEM_CERT_BEGIN_RE.search(data))
    has_priv_block = bool(PEM_PRIVATE_KEY_HEADER_RE.search(data))

    findings: list[Finding] = []
    if has_priv_block:
        findings.append(_private_key_filename_finding(display_path))
        if not has_cert_block:
            return findings

    for line_num, cert in _parse_certificates(data, suffix):
        try:
            sig_alg = _signature_algorithm_name(cert)
            (
                rule_id,
                algorithm,
                key_size,
                status,
                severity,
                remediation,
                nist_level,
                pub_detail,
            ) = _inspect_public_key(cert)
        except Exception:
            continue

        findings.append(
            Finding(
                rule_id=rule_id,
                file=display_path,
                line=line_num,
                snippet=f"X.509 certificate: pubkey={pub_detail}, sig_alg={sig_alg}",
                algorithm=algorithm,
                key_size=key_size,
                purpose=Purpose.SIGNATURE,
                status=status,
                severity=severity,
                confidence=Confidence.HIGH,
                file_context=FileContext.CERT,
                nist_level=nist_level,
                remediation=remediation,
                score=0,
                score_breakdown={},
            )
        )

    return findings


__all__ = [
    "CERT_FILE_EXTENSIONS",
    "PRIVATE_KEY_EXTENSIONS",
    "is_cert_file",
    "is_cert_or_key_file",
    "is_private_key_filename",
    "scan_cert_file",
]

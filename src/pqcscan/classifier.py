"""Algorithm normalization, quantum status mapping, NIST level assignment, and severity classification."""

from __future__ import annotations

from dataclasses import replace

from pqcscan.models import Finding, QuantumStatus, Severity

_ALGORITHM_ALIASES: dict[str, str] = {
    "rsa": "RSA",
    "rsa-jwt": "RSA",
    "rsa-pss": "RSA-PSS",
    "rs256": "RSA",
    "rs384": "RSA",
    "rs512": "RSA",
    "ps256": "RSA-PSS",
    "ps384": "RSA-PSS",
    "ps512": "RSA-PSS",
    "ec": "ECC",
    "ecc": "ECC",
    "ecdsa": "ECDSA",
    "es256": "ECDSA",
    "es384": "ECDSA",
    "es512": "ECDSA",
    "ecdh": "ECDH",
    "ecdhe": "ECDHE",
    "ecdh/dh": "ECDH/DH",
    "dh": "DH",
    "diffiehellman": "DH",
    "dsa": "DSA",
    "ed25519": "Ed25519",
    "ed448": "Ed448",
    "eddsa": "EdDSA",
    "x25519": "X25519",
    "x448": "X448",
    "xdh": "XDH",
    "rsa/ecdsa": "RSA/ECDSA",
    "rsa/ecc/dh": "RSA/ECC/DH",
    "aes-128": "AES-128",
    "aes128": "AES-128",
    "aes_128": "AES-128",
    "aes-128-gcm": "AES-128",
    "aes-128-cbc": "AES-128",
    "aes-256": "AES-256",
    "aes-256-gcm": "AES-256",
    "x25519mlkem768": "X25519MLKEM768",
    "mlkem768x25519": "X25519MLKEM768",
    "ml-kem": "ML-KEM",
    "ml-kem-512": "ML-KEM-512",
    "ml-kem-768": "ML-KEM-768",
    "ml-kem-1024": "ML-KEM-1024",
    "ml-dsa": "ML-DSA",
    "ml-dsa-44": "ML-DSA-44",
    "ml-dsa-65": "ML-DSA-65",
    "ml-dsa-87": "ML-DSA-87",
    "slh-dsa": "SLH-DSA",
    "liboqs-pqc": "ML-KEM",
    "tls-legacy-protocol": "TLS-Legacy-Protocol",
    "privatekey": "PrivateKey",
}

_SHOR_BROKEN_ALGS: frozenset[str] = frozenset(
    {
        "RSA",
        "RSA-PSS",
        "ECC",
        "ECDSA",
        "ECDH",
        "ECDHE",
        "ECDH/DH",
        "DH",
        "DSA",
        "Ed25519",
        "Ed448",
        "EdDSA",
        "X25519",
        "X448",
        "XDH",
        "RSA/ECDSA",
        "RSA/ECC/DH",
    }
)

_GROVER_WEAKENED_ALGS: frozenset[str] = frozenset({"AES-128", "SHA-256", "SHA256"})
_HYBRID_ALGS: frozenset[str] = frozenset({"X25519MLKEM768"})
_QUANTUM_SAFE_PREFIXES: tuple[str, ...] = ("ML-KEM", "ML-DSA", "SLH-DSA", "LMS", "XMSS", "AES-256")


def normalize_algorithm(algorithm: str) -> str:
    """Normalize algorithm variants and casing into canonical CBOM/classifier names."""
    cleaned = algorithm.strip()
    if not cleaned:
        return "UNKNOWN"

    lower = cleaned.lower()
    if lower in _ALGORITHM_ALIASES:
        return _ALGORITHM_ALIASES[lower]

    if lower.startswith("slh-dsa-"):
        parts = cleaned.split("-")
        if len(parts) == 4:
            return f"SLH-DSA-{parts[2].upper()}-{parts[3].lower()}"
        return cleaned.upper()

    if lower.startswith("aes-128") or lower.startswith("aes_128") or lower == "a128gcm":
        return "AES-128"

    if lower.startswith("aes-256") or lower.startswith("aes_256"):
        return "AES-256"

    if lower.startswith("rsa/"):
        return "RSA"

    if lower.endswith("withrsa") or lower.endswith("withrsaandmgf1"):
        return "RSA"

    return cleaned


def map_status(
    algorithm: str,
    current_status: QuantumStatus | None = None,
) -> QuantumStatus:
    """Map a normalized algorithm name to its post-quantum vulnerability status."""
    norm = normalize_algorithm(algorithm)

    if current_status is QuantumStatus.INFO:
        return QuantumStatus.INFO
    if norm in _HYBRID_ALGS:
        return QuantumStatus.HYBRID
    if norm.startswith(_QUANTUM_SAFE_PREFIXES):
        return QuantumStatus.QUANTUM_SAFE
    if norm in _GROVER_WEAKENED_ALGS:
        return QuantumStatus.GROVER_WEAKENED
    if norm in _SHOR_BROKEN_ALGS:
        return QuantumStatus.SHOR_BROKEN
    if current_status is not None:
        return current_status
    return QuantumStatus.INFO


def assign_nist_level(
    algorithm: str,
    key_size: int | None = None,
    default_level: int | None = None,
) -> int | None:
    """Assign target NIST PQC security category (1, 2, 3, or 5)."""
    norm = normalize_algorithm(algorithm)

    if norm == "ML-KEM-512":
        return 1
    if norm in {"ML-KEM-768", "ML-KEM", "X25519MLKEM768"}:
        return 3
    if norm == "ML-KEM-1024":
        return 5

    if norm == "ML-DSA-44":
        return 2
    if norm in {"ML-DSA-65", "ML-DSA"}:
        return 3
    if norm == "ML-DSA-87":
        return 5

    if norm.startswith("SLH-DSA-"):
        if "-128" in norm:
            return 1
        if "-192" in norm:
            return 3
        if "-256" in norm:
            return 5

    if norm in {"AES-128", "AES-256"}:
        return 5

    if norm in {"Ed448", "X448"}:
        return 5

    if norm in {"RSA", "RSA-PSS", "DH", "DSA"} and key_size is not None:
        if key_size >= 4096:
            return 5
        return default_level if default_level is not None else 3

    if norm in {"ECC", "ECDSA", "ECDH", "ECDHE"} and key_size is not None:
        if key_size >= 384:
            return 5
        return default_level if default_level is not None else 3

    return default_level if default_level is not None else 3


def severity_label(score: int, thresholds: dict[str, int] | None = None) -> Severity:
    """Map numeric 0-100 score to Severity (Critical 80+, High 60-79, Medium 30-59, Low <30)."""
    cfg = thresholds or {}
    critical_min = int(cfg.get("critical", 80))
    high_min = int(cfg.get("high", 60))
    medium_min = int(cfg.get("medium", 30))

    if score >= critical_min:
        return Severity.CRITICAL
    if score >= high_min:
        return Severity.HIGH
    if score >= medium_min:
        return Severity.MEDIUM
    return Severity.LOW


def assign_severity(
    score: int,
    status: QuantumStatus,
    thresholds: dict[str, int] | None = None,
) -> Severity:
    """Assign Severity considering compliant/informational status and numeric score."""
    if status in (QuantumStatus.QUANTUM_SAFE, QuantumStatus.HYBRID, QuantumStatus.INFO):
        return Severity.INFO
    return severity_label(score, thresholds=thresholds)


def classify_finding(
    finding: Finding,
    thresholds: dict[str, int] | None = None,
) -> Finding:
    """Return a Finding with normalized algorithm, mapped status, nist_level, and severity."""
    norm_alg = normalize_algorithm(finding.algorithm)
    mapped_status = map_status(norm_alg, current_status=finding.status)
    nist_level = assign_nist_level(
        norm_alg,
        key_size=finding.key_size,
        default_level=finding.nist_level,
    )
    severity = assign_severity(finding.score, mapped_status, thresholds=thresholds)
    return replace(
        finding,
        algorithm=norm_alg,
        status=mapped_status,
        nist_level=nist_level,
        severity=severity,
    )


__all__ = [
    "assign_nist_level",
    "assign_severity",
    "classify_finding",
    "map_status",
    "normalize_algorithm",
    "severity_label",
]

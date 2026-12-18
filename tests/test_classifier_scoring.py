"""Tests for algorithm classification, NIST level mapping, and deterministic 0-100 scoring."""

from __future__ import annotations

import pytest

from pqcscan.classifier import (
    assign_nist_level,
    classify_finding,
    map_status,
    normalize_algorithm,
    severity_label,
)
from pqcscan.models import Confidence, FileContext, Finding, Purpose, QuantumStatus, Severity
from pqcscan.scoring import MoscaParams, load_policy, score_finding, score_findings


def _make_finding(**overrides: object) -> Finding:
    defaults: dict[str, object] = {
        "rule_id": "TEST-RULE",
        "file": "src/crypto.py",
        "line": 10,
        "snippet": "rsa.generate_private_key(key_size=2048)",
        "algorithm": "RSA",
        "key_size": 2048,
        "purpose": Purpose.SIGNATURE,
        "status": QuantumStatus.SHOR_BROKEN,
        "severity": Severity.HIGH,
        "confidence": Confidence.HIGH,
        "file_context": FileContext.SOURCE,
        "nist_level": 3,
        "remediation": "Use ML-DSA-65",
        "score": 0,
        "score_breakdown": {},
    }
    defaults.update(overrides)
    return Finding(**defaults)  # type: ignore[arg-type]


def test_normalize_algorithm_and_status_mapping() -> None:
    assert normalize_algorithm("DiffieHellman") == "DH"
    assert normalize_algorithm("RS256") == "RSA"
    assert normalize_algorithm("aes-128-gcm") == "AES-128"
    assert normalize_algorithm("mlkem768x25519") == "X25519MLKEM768"
    assert normalize_algorithm("slh-dsa-sha2-128f") == "SLH-DSA-SHA2-128f"

    assert map_status("RSA") is QuantumStatus.SHOR_BROKEN
    assert map_status("AES-128") is QuantumStatus.GROVER_WEAKENED
    assert map_status("X25519MLKEM768") is QuantumStatus.HYBRID
    assert map_status("ML-KEM-768") is QuantumStatus.QUANTUM_SAFE
    assert map_status("TLS-Legacy-Protocol", QuantumStatus.INFO) is QuantumStatus.INFO


def test_assign_nist_level() -> None:
    assert assign_nist_level("ML-KEM-512") == 1
    assert assign_nist_level("ML-DSA-44") == 2
    assert assign_nist_level("ML-KEM-768") == 3
    assert assign_nist_level("ML-KEM-1024") == 5
    assert assign_nist_level("RSA", key_size=4096) == 5
    assert assign_nist_level("ECDSA", key_size=384) == 5
    assert assign_nist_level("RSA", key_size=2048) == 3


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (100, Severity.CRITICAL),
        (80, Severity.CRITICAL),
        (79, Severity.HIGH),
        (60, Severity.HIGH),
        (59, Severity.MEDIUM),
        (30, Severity.MEDIUM),
        (29, Severity.LOW),
        (0, Severity.LOW),
    ],
)
def test_severity_label_boundaries(score: int, expected: Severity) -> None:
    assert severity_label(score) is expected


def test_scoring_is_deterministic_and_breakdown_sums_to_score() -> None:
    policy = load_policy()
    cases = [
        _make_finding(purpose=Purpose.KEY_EXCHANGE, file_context=FileContext.CONFIG, key_size=None),
        _make_finding(purpose=Purpose.ENCRYPTION, key_size=1024),
        _make_finding(rule_id="CERT-X509-RSA", file="certs/ca.pem", file_context=FileContext.CERT),
        _make_finding(rule_id="JWT-ASYM", file="auth/jwt.js", confidence=Confidence.MEDIUM, key_size=None),
        _make_finding(algorithm="AES-128", key_size=128, purpose=Purpose.ENCRYPTION, status=QuantumStatus.GROVER_WEAKENED),
        _make_finding(file="tests/test_rsa.py", file_context=FileContext.TEST, confidence=Confidence.LOW),
        _make_finding(algorithm="ML-KEM-768", purpose=Purpose.KEY_EXCHANGE, status=QuantumStatus.QUANTUM_SAFE),
        _make_finding(algorithm="X25519MLKEM768", purpose=Purpose.KEY_EXCHANGE, status=QuantumStatus.HYBRID),
        _make_finding(algorithm="TLS-Legacy-Protocol", purpose=Purpose.KEY_EXCHANGE, status=QuantumStatus.INFO),
    ]

    for raw in cases:
        first = score_finding(raw, policy=policy)
        second = score_finding(raw, policy=policy)
        assert first == second
        assert 0 <= first.score <= 100
        assert sum(first.score_breakdown.values()) == first.score


def test_quantum_safe_and_hybrid_always_score_zero() -> None:
    safe = score_finding(
        _make_finding(
            algorithm="ML-KEM-768",
            purpose=Purpose.KEY_EXCHANGE,
            status=QuantumStatus.QUANTUM_SAFE,
            file_context=FileContext.CONFIG,
        )
    )
    hybrid = score_finding(
        _make_finding(
            algorithm="X25519MLKEM768",
            purpose=Purpose.KEY_EXCHANGE,
            status=QuantumStatus.HYBRID,
            file_context=FileContext.CONFIG,
        )
    )
    assert safe.score == 0
    assert safe.severity is Severity.INFO
    assert sum(safe.score_breakdown.values()) == 0
    assert hybrid.score == 0
    assert hybrid.severity is Severity.INFO
    assert sum(hybrid.score_breakdown.values()) == 0


def test_purpose_exposure_key_strength_confidence_and_mosca_ordering() -> None:
    kex = score_finding(_make_finding(purpose=Purpose.KEY_EXCHANGE, key_size=2048))
    enc = score_finding(_make_finding(purpose=Purpose.ENCRYPTION, key_size=2048))
    long_sig = score_finding(
        _make_finding(rule_id="CERT-X509-RSA", file="ca.pem", file_context=FileContext.CERT)
    )
    session_sig = score_finding(
        _make_finding(rule_id="JWT-ASYM", file="jwt.py", file_context=FileContext.SOURCE)
    )
    assert kex.score > session_sig.score
    assert enc.score > session_sig.score
    assert long_sig.score > session_sig.score

    # Exposure ordering: cert/config > source > test
    in_config = score_finding(_make_finding(file_context=FileContext.CONFIG))
    in_source = score_finding(_make_finding(file_context=FileContext.SOURCE))
    in_test = score_finding(_make_finding(file_context=FileContext.TEST))
    assert in_config.score > in_source.score > in_test.score

    # Key strength ordering: 1024 > 2048 > 4096
    rsa_1024 = score_finding(_make_finding(key_size=1024))
    rsa_2048 = score_finding(_make_finding(key_size=2048))
    rsa_4096 = score_finding(_make_finding(key_size=4096))
    assert rsa_1024.score > rsa_2048.score > rsa_4096.score

    # Confidence multiplier ordering
    high_c = score_finding(_make_finding(confidence=Confidence.HIGH))
    med_c = score_finding(_make_finding(confidence=Confidence.MEDIUM))
    low_c = score_finding(_make_finding(confidence=Confidence.LOW))
    assert high_c.score > med_c.score > low_c.score

    # Mosca urgency ordering
    urgent = score_finding(
        _make_finding(purpose=Purpose.KEY_EXCHANGE),
        mosca=MoscaParams(data_lifetime_years=15, migration_years=6, quantum_arrival_year=2030),
    )
    relaxed = score_finding(
        _make_finding(purpose=Purpose.KEY_EXCHANGE),
        mosca=MoscaParams(data_lifetime_years=1, migration_years=1, quantum_arrival_year=2040),
    )
    assert urgent.score > relaxed.score
    assert sum(urgent.score_breakdown.values()) == urgent.score
    assert sum(relaxed.score_breakdown.values()) == relaxed.score


def test_score_findings_sorts_descending_and_classifies() -> None:
    raw = [
        _make_finding(algorithm="ML-KEM-768", status=QuantumStatus.QUANTUM_SAFE),
        _make_finding(algorithm="DiffieHellman", purpose=Purpose.KEY_EXCHANGE, file_context=FileContext.CONFIG),
        _make_finding(algorithm="RS256", rule_id="JWT-ASYM", confidence=Confidence.MEDIUM),
    ]
    scored = score_findings(raw)
    assert [f.score for f in scored] == sorted((f.score for f in scored), reverse=True)
    assert scored[0].algorithm == "DH"
    assert scored[-1].score == 0
    assert classify_finding(raw[1]).algorithm == "DH"

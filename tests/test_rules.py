"""Validation and behavior tests for pqcscan YAML rules and rule loader."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from pqcscan.models import Confidence, Purpose, QuantumStatus, Rule
from pqcscan.rules import (
    REQUIRED_FIELDS,
    RuleValidationError,
    VALID_NIST_CATEGORIES,
    load_rules,
    validate_and_compile_rule,
)


def test_builtin_rules_load_with_unique_ids() -> None:
    rules = load_rules()
    assert len(rules) == 23
    ids = [rule.id for rule in rules]
    assert len(ids) == len(set(ids)), "Duplicate rule IDs detected"


@pytest.mark.parametrize("rule", load_rules(), ids=lambda r: r.id)
def test_every_builtin_rule_has_required_fields_and_valid_regex(rule: Rule) -> None:
    assert isinstance(rule.id, str) and rule.id
    assert isinstance(rule.description, str) and rule.description
    assert isinstance(rule.file_globs, tuple) and len(rule.file_globs) > 0
    assert isinstance(rule.pattern, str) and rule.pattern
    assert isinstance(rule.compiled_pattern, re.Pattern)
    assert isinstance(rule.algorithm, str) and rule.algorithm
    assert isinstance(rule.purpose, Purpose)
    assert isinstance(rule.status, QuantumStatus)
    assert rule.key_size is None
    assert isinstance(rule.confidence, Confidence)
    assert isinstance(rule.remediation, str) and rule.remediation
    assert rule.target_nist_category in VALID_NIST_CATEGORIES
    if rule.requires_pattern is not None:
        assert isinstance(rule.compiled_requires_pattern, re.Pattern)


def test_nginx_ssl_protocols_ignores_tls13_only_and_flags_legacy() -> None:
    rules_by_id = {r.id: r for r in load_rules()}
    rule = rules_by_id["NGINX-SSL-PROTOCOLS"]
    assert rule.status is QuantumStatus.INFO
    assert rule.compiled_pattern.search("ssl_protocols TLSv1.3;") is None
    assert rule.compiled_pattern.search("ssl_protocols TLSv1.2 TLSv1.3;") is not None
    assert rule.compiled_pattern.search("ssl_protocols TLSv1 TLSv1.1;") is not None


def test_jwt_rule_matches_json_and_modern_algs() -> None:
    rules_by_id = {r.id: r for r in load_rules()}
    rule = rules_by_id["JWT-ASYM"]
    for sample, expected_alg in [
        ('{"alg": "RS256"}', "RSA"),
        ('{"alg": "PS384"}', "RSA-PSS"),
        ('algorithm="EdDSA"', "EdDSA"),
        ('algorithms=["HS256", "ES256"]', "ECDSA"),
    ]:
        match = rule.compiled_pattern.search(sample)
        assert match is not None, f"Expected match for {sample}"
        assert rule.resolve_algorithm(match.group("alg")) == expected_alg
        assert rule.resolve_purpose(match.group("alg")) is Purpose.SIGNATURE


def test_case_insensitive_mapping_and_fallback_defaults() -> None:
    rules_by_id = {r.id: r for r in load_rules()}
    nist_rule = rules_by_id["PQC-QUANTUM-SAFE-NIST"]

    assert nist_rule.resolve_algorithm("slh-dsa-sha2-128f") == "SLH-DSA-SHA2-128f"
    assert nist_rule.resolve_algorithm("SLH-DSA-SHAKE-256S") == "SLH-DSA-SHAKE-256s"
    assert nist_rule.resolve_purpose("SLH-DSA-SHA2-192F") is Purpose.SIGNATURE
    assert nist_rule.resolve_purpose("ml-kem-768") is Purpose.KEY_EXCHANGE

    # Missing or unmapped capture falls back to rule defaults
    assert nist_rule.resolve_algorithm(None) == nist_rule.algorithm
    assert nist_rule.resolve_algorithm("UNKNOWN-ALG") == nist_rule.algorithm
    assert nist_rule.resolve_purpose(None) is nist_rule.purpose
    assert nist_rule.resolve_purpose("UNKNOWN-ALG") is nist_rule.purpose


def test_ssh_and_hybrid_rule_details() -> None:
    rules_by_id = {r.id: r for r in load_rules()}
    ssh_hostkey = rules_by_id["SSH-HOSTKEY-CLASSICAL"]
    assert ssh_hostkey.remediation == (
        "No standard PQ host key in OpenSSH yet; plan ML-DSA when supported. "
        "Rotating to ed25519 is still quantum-vulnerable."
    )
    hybrid = rules_by_id["HYBRID-X25519MLKEM768"]
    assert "sshd_config" in hybrid.file_globs
    assert hybrid.status is QuantumStatus.HYBRID
    assert hybrid.key_size is None


def test_pycryptodome_rules_have_import_requires_pattern() -> None:
    rules_by_id = {r.id: r for r in load_rules()}
    for rule_id in ("PY-PYCRYPTODOME-RSA", "PY-PYCRYPTODOME-ECC"):
        rule = rules_by_id[rule_id]
        assert rule.compiled_requires_pattern is not None
        assert rule.compiled_requires_pattern.search("from Crypto.PublicKey import RSA") is not None
        assert rule.compiled_requires_pattern.search("import json") is None


def _valid_raw_rule() -> dict[str, object]:
    return {
        "id": "TEST-RULE-1",
        "description": "Test rule",
        "file_globs": ["*.py"],
        "pattern": r"foo\((?P<key_size>\d+)\)",
        "flags": [],
        "algorithm": "RSA",
        "purpose": "signature",
        "status": "shor_broken",
        "key_size": None,
        "confidence": "high",
        "remediation": "Use ML-DSA",
        "target_nist_category": 3,
    }


@pytest.mark.parametrize("missing_field", REQUIRED_FIELDS)
def test_missing_required_field_raises_clear_error(missing_field: str) -> None:
    raw = _valid_raw_rule()
    del raw[missing_field]
    with pytest.raises(RuleValidationError, match=missing_field):
        validate_and_compile_rule(raw, source="test.yaml", index=0)


def test_invalid_regex_raises_clear_error() -> None:
    raw = _valid_raw_rule()
    raw["pattern"] = r"[unclosed("
    with pytest.raises(RuleValidationError, match="invalid regex in 'pattern'"):
        validate_and_compile_rule(raw, source="bad.yaml", index=0)


def test_duplicate_rule_ids_across_files_raises_error(tmp_path: Path) -> None:
    yaml_body = (
        'version: "1.0"\n'
        "rules:\n"
        '  - id: "DUP-1"\n'
        '    description: "Dup"\n'
        '    file_globs: ["*.py"]\n'
        '    pattern: "rsa"\n'
        '    algorithm: "RSA"\n'
        '    purpose: "signature"\n'
        '    status: "shor_broken"\n'
        "    key_size: null\n"
        '    confidence: "high"\n'
        '    remediation: "Use ML-DSA"\n'
        "    target_nist_category: 3\n"
    )
    (tmp_path / "a.yaml").write_text(yaml_body, encoding="utf-8")
    (tmp_path / "b.yaml").write_text(yaml_body, encoding="utf-8")

    with pytest.raises(RuleValidationError, match="Duplicate rule id 'DUP-1'"):
        load_rules(rules_dir=tmp_path)

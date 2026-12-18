"""Deterministic, explainable 0-100 migration priority scoring engine."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, replace
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from pqcscan.classifier import assign_severity, classify_finding
from pqcscan.models import FileContext, Finding, Purpose, QuantumStatus, Severity

BUILTIN_POLICY_PATH = Path(__file__).resolve().parent / "policy.yaml"


@dataclass(frozen=True, slots=True)
class MoscaParams:
    """Mosca theorem parameters: X (data lifetime) + Y (migration time) > Z (quantum arrival)."""

    data_lifetime_years: int = 10
    migration_years: int = 5
    quantum_arrival_year: int = 2033


@lru_cache(maxsize=4)
def _load_policy_cached(resolved_path: str) -> dict[str, Any]:
    path = Path(resolved_path)
    if not path.is_file():
        raise FileNotFoundError(f"Policy file does not exist: {path}")
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Invalid policy YAML structure in {path}")
    return data


def load_policy(policy_path: Path | str | None = None) -> dict[str, Any]:
    """Load NIST IR 8547 / CNSA 2.0 policy and scoring configuration from YAML."""
    path = Path(policy_path) if policy_path is not None else BUILTIN_POLICY_PATH
    return _load_policy_cached(str(path.resolve()))


def default_mosca_params(policy: dict[str, Any] | None = None) -> MoscaParams:
    """Build default MoscaParams from policy.yaml."""
    pol = policy if policy is not None else load_policy()
    raw = pol.get("mosca_defaults", {})
    return MoscaParams(
        data_lifetime_years=int(raw.get("data_lifetime_years", 10)),
        migration_years=int(raw.get("migration_years", 5)),
        quantum_arrival_year=int(raw.get("quantum_arrival_year", 2033)),
    )


def _purpose_bucket(finding: Finding) -> str:
    if finding.status is QuantumStatus.INFO:
        return "info_hygiene"
    if finding.purpose is Purpose.KEY_EXCHANGE:
        return "key_exchange"
    if finding.purpose is Purpose.ENCRYPTION:
        return "encryption"
    if finding.purpose is Purpose.HASH:
        return "hash"

    # Differentiate long-lived signatures (certs, SSH host keys) from session signatures (JWT)
    if finding.file_context in (FileContext.CERT, FileContext.INFRA) or finding.rule_id.startswith(
        ("CERT-", "SSH-HOSTKEY")
    ):
        return "long_lived_signature"
    if finding.rule_id == "JWT-ASYM" or "jwt" in finding.file.lower():
        return "session_signature"
    return "signature"


def _key_strength_points(finding: Finding, scoring_cfg: dict[str, Any]) -> int:
    cfg = scoring_cfg.get("key_size_adjustments", {})
    if finding.status is QuantumStatus.INFO:
        return 0

    if finding.status is QuantumStatus.GROVER_WEAKENED:
        if finding.key_size is None or finding.key_size <= 128:
            return int(cfg.get("grover_128_bit_bonus", 5))
        return 0

    below = int(cfg.get("below_threshold_bonus", 15))
    at_or_unknown = int(cfg.get("at_or_unknown_threshold_bonus", 8))
    above = int(cfg.get("above_threshold_bonus", 4))

    if finding.key_size is None:
        return at_or_unknown

    ecc_algs = {"ECC", "ECDSA", "ECDH", "ECDHE", "Ed25519", "Ed448", "X25519", "X448", "XDH"}
    if finding.algorithm in ecc_algs:
        threshold = int(cfg.get("weak_asymmetric_threshold_ecc", 256))
    else:
        threshold = int(cfg.get("weak_asymmetric_threshold_rsa", 2048))

    if finding.key_size < threshold:
        return below
    if finding.key_size == threshold:
        return at_or_unknown
    return above


def _mosca_points(
    finding: Finding,
    mosca: MoscaParams,
    reference_year: int,
) -> int:
    if finding.status is QuantumStatus.INFO:
        return 0

    years_to_quantum = max(0, mosca.quantum_arrival_year - reference_year)
    effective_lifetime = (
        mosca.data_lifetime_years
        if finding.purpose in (Purpose.KEY_EXCHANGE, Purpose.ENCRYPTION)
        else max(1, mosca.data_lifetime_years // 2)
    )
    deficit = (effective_lifetime + mosca.migration_years) - years_to_quantum

    if deficit > 0:
        pts = min(15, 5 + deficit)
    elif deficit == 0:
        pts = 3
    else:
        pts = 0

    if finding.status is QuantumStatus.GROVER_WEAKENED:
        return pts // 2
    return pts


def _policy_deadline_points(
    finding: Finding,
    policy: dict[str, Any],
    mosca: MoscaParams,
    reference_year: int,
) -> int:
    scoring_cfg = policy.get("scoring", {})
    urgency = scoring_cfg.get("timeline_urgency", {})

    if finding.status is QuantumStatus.INFO:
        return int(urgency.get("info_policy_bonus", 2))
    if finding.status is QuantumStatus.GROVER_WEAKENED:
        return int(urgency.get("grover_policy_bonus", 4))

    standards = policy.get("standards", {})
    nist = standards.get("nist_ir_8547", {})
    cnsa = standards.get("cnsa_2_0", {})

    deprecate_year = int(nist.get("deprecate_year", 2030))
    disallow_year = int(nist.get("disallow_year", 2035))
    cnsa_milestones = cnsa.get("milestones", {})
    earliest_cnsa = min((int(v) for v in cnsa_milestones.values()), default=2025)

    ready_year = reference_year + mosca.migration_years
    pts = 0
    if ready_year >= deprecate_year or reference_year >= deprecate_year:
        pts += int(urgency.get("nist_deprecate_imminent_bonus", 8))
    if ready_year >= disallow_year or reference_year >= disallow_year:
        pts += int(urgency.get("nist_disallow_crossed_bonus", 4))
    if reference_year >= earliest_cnsa:
        pts += int(urgency.get("cnsa_2025_active_bonus", 4))
    return pts


def score_finding(
    finding: Finding,
    policy: dict[str, Any] | None = None,
    mosca: MoscaParams | None = None,
    classify: bool = True,
) -> Finding:
    """Compute a deterministic 0-100 migration priority score and full breakdown."""
    pol = policy if policy is not None else load_policy()
    scoring_cfg = pol.get("scoring", {})
    thresholds = scoring_cfg.get("severity_thresholds", {})

    item = classify_finding(finding, thresholds=thresholds) if classify else finding

    if item.status in (QuantumStatus.QUANTUM_SAFE, QuantumStatus.HYBRID):
        zero_breakdown = {
            "status_base": 0,
            "purpose": 0,
            "exposure": 0,
            "key_strength": 0,
            "mosca": 0,
            "policy_deadline": 0,
            "confidence_adjustment": 0,
        }
        return replace(
            item,
            score=0,
            score_breakdown=zero_breakdown,
            severity=Severity.INFO,
        )

    mosca_cfg = mosca if mosca is not None else default_mosca_params(pol)
    reference_year = int(pol.get("reference_year", 2026))

    status_pts = int(scoring_cfg.get("status_points", {}).get(item.status.value, 0))
    purpose_pts = int(scoring_cfg.get("purpose_points", {}).get(_purpose_bucket(item), 15))
    exposure_pts = int(scoring_cfg.get("context_adjustments", {}).get(item.file_context.value, 0))
    key_strength_pts = _key_strength_points(item, scoring_cfg)
    mosca_pts = _mosca_points(item, mosca_cfg, reference_year)
    policy_pts = _policy_deadline_points(item, pol, mosca_cfg, reference_year)

    subtotal = (
        status_pts
        + purpose_pts
        + exposure_pts
        + key_strength_pts
        + mosca_pts
        + policy_pts
    )

    conf_mult = float(
        scoring_cfg.get("confidence_multipliers", {}).get(item.confidence.value, 1.0)
    )
    weighted_total = round(subtotal * conf_mult)
    confidence_adjustment = weighted_total - subtotal

    min_score = int(scoring_cfg.get("min_score", 0))
    max_score = int(scoring_cfg.get("max_score", 100))
    final_score = max(min_score, min(max_score, weighted_total))

    breakdown: dict[str, int] = {
        "status_base": status_pts,
        "purpose": purpose_pts,
        "exposure": exposure_pts,
        "key_strength": key_strength_pts,
        "mosca": mosca_pts,
        "policy_deadline": policy_pts,
        "confidence_adjustment": confidence_adjustment,
    }
    if final_score != weighted_total:
        breakdown["clamp_adjustment"] = final_score - weighted_total

    severity = assign_severity(final_score, item.status, thresholds=thresholds)
    return replace(
        item,
        score=final_score,
        score_breakdown=breakdown,
        severity=severity,
    )


def score_findings(
    findings: Sequence[Finding],
    policy: dict[str, Any] | None = None,
    mosca: MoscaParams | None = None,
    classify: bool = True,
) -> list[Finding]:
    """Classify and score a collection of Findings, sorted by descending priority score."""
    pol = policy if policy is not None else load_policy()
    mosca_cfg = mosca if mosca is not None else default_mosca_params(pol)
    scored = [
        score_finding(f, policy=pol, mosca=mosca_cfg, classify=classify)
        for f in findings
    ]
    scored.sort(key=lambda f: (-f.score, f.file, f.line, f.rule_id))
    return scored


__all__ = [
    "BUILTIN_POLICY_PATH",
    "MoscaParams",
    "default_mosca_params",
    "load_policy",
    "score_finding",
    "score_findings",
]

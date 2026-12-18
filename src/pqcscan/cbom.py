"""CycloneDX 1.6 Cryptography Bill of Materials (CBOM) JSON exporter."""

from __future__ import annotations

import datetime as dt
import json
import uuid
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from pqcscan import __version__
from pqcscan.models import FileContext, Finding, Purpose

_PURPOSE_TO_CRYPTO_FUNCTION: dict[Purpose, list[str]] = {
    Purpose.KEY_EXCHANGE: ["keyagree", "encapsulate"],
    Purpose.SIGNATURE: ["sign", "verify"],
    Purpose.ENCRYPTION: ["encrypt", "decrypt"],
    Purpose.HASH: ["digest"],
}

_PURPOSE_TO_PRIMITIVE: dict[Purpose, str] = {
    Purpose.KEY_EXCHANGE: "key-agree",
    Purpose.SIGNATURE: "signature",
    Purpose.ENCRYPTION: "ae",
    Purpose.HASH: "hash",
}


def _infer_primitive(finding: Finding) -> str:
    alg_upper = finding.algorithm.upper()
    if "ML-KEM" in alg_upper or "X25519MLKEM768" in alg_upper:
        return "kem"
    if finding.purpose is Purpose.ENCRYPTION and ("RSA" in alg_upper or "PKE" in alg_upper):
        return "pke"
    if finding.purpose is Purpose.ENCRYPTION and "AES" in alg_upper:
        return "block-cipher"
    return _PURPOSE_TO_PRIMITIVE.get(finding.purpose, "other")


def _finding_to_cbom_component(finding: Finding, index: int) -> dict[str, Any]:
    is_x509_cert = (
        finding.file_context is FileContext.CERT
        and finding.rule_id.startswith("CERT-X509-")
    )
    asset_name = (
        f"{finding.algorithm}-{finding.key_size}"
        if finding.key_size is not None
        else finding.algorithm
    )

    algorithm_props: dict[str, Any] = {
        "primitive": _infer_primitive(finding),
        "cryptoFunctions": _PURPOSE_TO_CRYPTO_FUNCTION.get(finding.purpose, ["other"]),
    }
    if finding.key_size is not None:
        algorithm_props["parameterSetIdentifier"] = str(finding.key_size)
    if finding.nist_level is not None:
        algorithm_props["nistQuantumSecurityLevel"] = finding.nist_level

    crypto_properties: dict[str, Any] = {
        "assetType": "certificate" if is_x509_cert else "algorithm",
        "algorithmProperties": algorithm_props,
    }

    return {
        "type": "cryptographic-asset",
        "bom-ref": f"pqcscan-{index}-{finding.rule_id.lower()}",
        "name": asset_name,
        "cryptoProperties": crypto_properties,
        "evidence": {
            "occurrences": [
                {
                    "location": finding.file,
                    "line": finding.line,
                    "additionalContext": finding.snippet,
                }
            ]
        },
        "properties": [
            {"name": "pqcscan:rule_id", "value": finding.rule_id},
            {"name": "pqcscan:purpose", "value": finding.purpose.value},
            {"name": "pqcscan:status", "value": finding.status.value},
            {"name": "pqcscan:severity", "value": finding.severity.value},
            {"name": "pqcscan:confidence", "value": finding.confidence.value},
            {"name": "pqcscan:file_context", "value": finding.file_context.value},
            {"name": "pqcscan:priority_score", "value": str(finding.score)},
            {"name": "pqcscan:score_breakdown", "value": json.dumps(finding.score_breakdown)},
            {"name": "pqcscan:remediation", "value": finding.remediation},
        ],
    }


def export_cbom(
    findings: Sequence[Finding],
    target: str = ".",
) -> dict[str, Any]:
    """Build a CycloneDX 1.6 JSON CBOM dictionary from scored Findings."""
    timestamp = dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()
    target_name = Path(target).name or target

    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "pqcscan",
                        "version": __version__,
                    }
                ]
            },
            "component": {
                "type": "application",
                "name": target_name,
            },
        },
        "components": [
            _finding_to_cbom_component(finding, idx)
            for idx, finding in enumerate(findings, start=1)
        ],
    }


def cbom_to_json(
    findings: Sequence[Finding],
    target: str = ".",
    indent: int = 2,
) -> str:
    """Serialize Findings as formatted CycloneDX 1.6 CBOM JSON."""
    return json.dumps(export_cbom(findings, target=target), indent=indent)


__all__ = ["cbom_to_json", "export_cbom"]

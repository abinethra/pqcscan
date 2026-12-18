"""Core domain models, enums, and rule/finding dataclasses for pqcscan."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import StrEnum


class Purpose(StrEnum):
    KEY_EXCHANGE = "key_exchange"
    SIGNATURE = "signature"
    ENCRYPTION = "encryption"
    HASH = "hash"


class QuantumStatus(StrEnum):
    SHOR_BROKEN = "shor_broken"
    GROVER_WEAKENED = "grover_weakened"
    QUANTUM_SAFE = "quantum_safe"
    HYBRID = "hybrid"
    INFO = "info"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Confidence(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class FileContext(StrEnum):
    SOURCE = "source"
    CONFIG = "config"
    INFRA = "infra"
    TEST = "test"
    DOCS = "docs"
    CERT = "cert"


@dataclass(frozen=True, slots=True)
class Rule:
    """Validated and compiled YAML detection rule."""

    id: str
    description: str
    file_globs: tuple[str, ...]
    pattern: str
    compiled_pattern: re.Pattern[str]
    flags: tuple[str, ...]
    algorithm: str
    purpose: Purpose
    status: QuantumStatus
    key_size: int | None
    confidence: Confidence
    remediation: str
    target_nist_category: int
    requires_pattern: str | None = None
    compiled_requires_pattern: re.Pattern[str] | None = None
    algorithm_map: dict[str, str] = field(default_factory=dict)
    purpose_map: dict[str, Purpose] = field(default_factory=dict)
    source_file: str | None = None

    def resolve_algorithm(self, captured_alg: str | None) -> str:
        """Return canonical algorithm using case-insensitive capture lookup with default fallback."""
        if captured_alg:
            mapped = self.algorithm_map.get(captured_alg.strip().lower())
            if mapped is not None:
                return mapped
        return self.algorithm

    def resolve_purpose(self, captured_alg: str | None) -> Purpose:
        """Return canonical purpose using case-insensitive capture lookup with default fallback."""
        if captured_alg:
            mapped = self.purpose_map.get(captured_alg.strip().lower())
            if mapped is not None:
                return mapped
        return self.purpose


@dataclass(slots=True)
class Finding:
    """Single cryptographic asset or policy observation discovered during a repository scan."""

    rule_id: str
    file: str
    line: int
    snippet: str
    algorithm: str
    key_size: int | None
    purpose: Purpose
    status: QuantumStatus
    severity: Severity
    confidence: Confidence
    file_context: FileContext
    nist_level: int | None
    remediation: str
    score: int
    score_breakdown: dict[str, int] = field(default_factory=dict)

"""YAML rule loading, schema validation, and regex compilation for pqcscan."""

from __future__ import annotations

import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import yaml

from pqcscan.models import Confidence, Purpose, QuantumStatus, Rule

BUILTIN_RULES_DIR = Path(__file__).resolve().parent

ALLOWED_FLAGS: dict[str, int] = {
    "IGNORECASE": re.IGNORECASE,
    "MULTILINE": re.MULTILINE,
    "DOTALL": re.DOTALL,
}

VALID_NIST_CATEGORIES = {1, 2, 3, 5}

REQUIRED_FIELDS = (
    "id",
    "description",
    "file_globs",
    "pattern",
    "algorithm",
    "purpose",
    "status",
    "key_size",
    "confidence",
    "remediation",
    "target_nist_category",
)


class RuleValidationError(ValueError):
    """Raised when a YAML rule file or rule definition fails schema or regex validation."""


def _require_non_empty_str(raw: dict[str, Any], field_name: str, ctx: str) -> str:
    value = raw.get(field_name)
    if not isinstance(value, str) or not value.strip():
        raise RuleValidationError(
            f"{ctx}: field '{field_name}' must be a non-empty string."
        )
    return value.strip()


def _parse_enum(enum_cls: type[Any], value: Any, field_name: str, ctx: str) -> Any:
    if not isinstance(value, str):
        allowed = ", ".join(member.value for member in enum_cls)
        raise RuleValidationError(
            f"{ctx}: field '{field_name}' must be one of [{allowed}], got {value!r}."
        )
    try:
        return enum_cls(value.strip())
    except ValueError as exc:
        allowed = ", ".join(member.value for member in enum_cls)
        raise RuleValidationError(
            f"{ctx}: invalid {field_name} {value!r}; expected one of [{allowed}]."
        ) from exc


def _compile_flags(raw_flags: Any, ctx: str) -> tuple[tuple[str, ...], int]:
    if raw_flags is None:
        return (), 0
    if not isinstance(raw_flags, list) or not all(
        isinstance(flag, str) for flag in raw_flags
    ):
        raise RuleValidationError(
            f"{ctx}: field 'flags' must be a list of strings (allowed: {sorted(ALLOWED_FLAGS)})."
        )

    normalized: list[str] = []
    combined = 0
    for flag in raw_flags:
        upper = flag.strip().upper()
        if upper not in ALLOWED_FLAGS:
            raise RuleValidationError(
                f"{ctx}: unsupported regex flag {flag!r}; allowed flags are {sorted(ALLOWED_FLAGS)}."
            )
        if upper not in normalized:
            normalized.append(upper)
            combined |= ALLOWED_FLAGS[upper]
    return tuple(normalized), combined


def validate_and_compile_rule(
    raw: Any,
    source: str = "<unknown>",
    index: int = 0,
) -> Rule:
    """Validate a single raw rule dictionary and compile its regexes."""
    if not isinstance(raw, dict):
        raise RuleValidationError(
            f"{source} [rule #{index}]: rule entry must be a mapping, got {type(raw).__name__}."
        )

    rule_id_preview = raw.get("id", f"#{index}")
    ctx = f"{source} [rule {rule_id_preview!r}]"

    missing = [field_name for field_name in REQUIRED_FIELDS if field_name not in raw]
    if missing:
        raise RuleValidationError(
            f"{ctx}: missing required field(s): {', '.join(missing)}."
        )

    rule_id = _require_non_empty_str(raw, "id", ctx)
    ctx = f"{source} [rule {rule_id!r}]"
    description = _require_non_empty_str(raw, "description", ctx)
    algorithm = _require_non_empty_str(raw, "algorithm", ctx)
    remediation = _require_non_empty_str(raw, "remediation", ctx)
    pattern = _require_non_empty_str(raw, "pattern", ctx)

    raw_globs = raw["file_globs"]
    if (
        not isinstance(raw_globs, list)
        or not raw_globs
        or not all(isinstance(g, str) and g.strip() for g in raw_globs)
    ):
        raise RuleValidationError(
            f"{ctx}: field 'file_globs' must be a non-empty list of non-empty glob strings."
        )
    file_globs = tuple(g.strip() for g in raw_globs)

    purpose = _parse_enum(Purpose, raw["purpose"], "purpose", ctx)
    status = _parse_enum(QuantumStatus, raw["status"], "status", ctx)
    confidence = _parse_enum(Confidence, raw["confidence"], "confidence", ctx)

    raw_key_size = raw["key_size"]
    if raw_key_size is not None:
        if isinstance(raw_key_size, bool) or not isinstance(raw_key_size, int) or raw_key_size <= 0:
            raise RuleValidationError(
                f"{ctx}: field 'key_size' must be null or a positive integer (bits), got {raw_key_size!r}."
            )

    raw_nist = raw["target_nist_category"]
    if (
        isinstance(raw_nist, bool)
        or not isinstance(raw_nist, int)
        or raw_nist not in VALID_NIST_CATEGORIES
    ):
        raise RuleValidationError(
            f"{ctx}: field 'target_nist_category' must be one of {sorted(VALID_NIST_CATEGORIES)}, got {raw_nist!r}."
        )

    flags_tuple, compiled_flags = _compile_flags(raw.get("flags", []), ctx)
    try:
        compiled_pattern = re.compile(pattern, compiled_flags)
    except re.error as exc:
        raise RuleValidationError(
            f"{ctx}: invalid regex in 'pattern': {exc}."
        ) from exc

    requires_pattern = raw.get("requires_pattern")
    compiled_requires: re.Pattern[str] | None = None
    if requires_pattern is not None:
        if not isinstance(requires_pattern, str) or not requires_pattern.strip():
            raise RuleValidationError(
                f"{ctx}: field 'requires_pattern' must be a non-empty string when provided."
            )
        try:
            compiled_requires = re.compile(requires_pattern, re.MULTILINE)
        except re.error as exc:
            raise RuleValidationError(
                f"{ctx}: invalid regex in 'requires_pattern': {exc}."
            ) from exc

    raw_alg_map = raw.get("algorithm_map") or {}
    if not isinstance(raw_alg_map, dict):
        raise RuleValidationError(f"{ctx}: field 'algorithm_map' must be a mapping.")
    algorithm_map: dict[str, str] = {}
    for key, val in raw_alg_map.items():
        if not isinstance(key, str) or not isinstance(val, str) or not val.strip():
            raise RuleValidationError(
                f"{ctx}: 'algorithm_map' entries must map non-empty strings to strings."
            )
        algorithm_map[key.strip().lower()] = val.strip()

    raw_purpose_map = raw.get("purpose_map") or {}
    if not isinstance(raw_purpose_map, dict):
        raise RuleValidationError(f"{ctx}: field 'purpose_map' must be a mapping.")
    purpose_map: dict[str, Purpose] = {}
    for key, val in raw_purpose_map.items():
        if not isinstance(key, str):
            raise RuleValidationError(
                f"{ctx}: 'purpose_map' keys must be strings, got {key!r}."
            )
        purpose_map[key.strip().lower()] = _parse_enum(Purpose, val, "purpose_map value", ctx)

    return Rule(
        id=rule_id,
        description=description,
        file_globs=file_globs,
        pattern=pattern,
        compiled_pattern=compiled_pattern,
        flags=flags_tuple,
        requires_pattern=requires_pattern,
        compiled_requires_pattern=compiled_requires,
        algorithm=algorithm,
        algorithm_map=algorithm_map,
        purpose=purpose,
        purpose_map=purpose_map,
        status=status,
        key_size=raw_key_size,
        confidence=confidence,
        remediation=remediation,
        target_nist_category=raw_nist,
        source_file=source,
    )


def load_rules_from_file(path: Path | str) -> list[Rule]:
    """Load and validate all rules from a single YAML file."""
    file_path = Path(path)
    if not file_path.is_file():
        raise RuleValidationError(f"Rule file does not exist: {file_path}")

    try:
        content = yaml.safe_load(file_path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise RuleValidationError(f"{file_path}: invalid YAML syntax: {exc}") from exc

    if not isinstance(content, dict) or "rules" not in content:
        raise RuleValidationError(
            f"{file_path}: top-level YAML document must be a mapping containing a 'rules' list."
        )

    raw_rules = content["rules"]
    if not isinstance(raw_rules, list):
        raise RuleValidationError(f"{file_path}: 'rules' must be a list.")

    return [
        validate_and_compile_rule(entry, source=str(file_path), index=idx)
        for idx, entry in enumerate(raw_rules)
    ]


def load_rules(
    rules_dir: Path | str | None = None,
    extra_files: Sequence[Path | str] | None = None,
) -> list[Rule]:
    """Load, validate, and compile all rules from built-in or specified rule directories."""
    directory = Path(rules_dir) if rules_dir is not None else BUILTIN_RULES_DIR
    if not directory.is_dir():
        raise RuleValidationError(f"Rules directory does not exist: {directory}")

    yaml_files = sorted(
        [*directory.glob("*.yaml"), *directory.glob("*.yml")],
        key=lambda p: p.name,
    )
    if extra_files:
        yaml_files.extend(Path(p) for p in extra_files)

    if not yaml_files:
        raise RuleValidationError(f"No YAML rule files found in {directory}")

    loaded: list[Rule] = []
    seen_ids: dict[str, str] = {}
    for yaml_path in yaml_files:
        for rule in load_rules_from_file(yaml_path):
            if rule.id in seen_ids:
                raise RuleValidationError(
                    f"Duplicate rule id {rule.id!r} in {yaml_path} (already defined in {seen_ids[rule.id]})."
                )
            seen_ids[rule.id] = str(yaml_path)
            loaded.append(rule)

    return loaded


__all__ = [
    "ALLOWED_FLAGS",
    "BUILTIN_RULES_DIR",
    "REQUIRED_FIELDS",
    "RuleValidationError",
    "VALID_NIST_CATEGORIES",
    "load_rules",
    "load_rules_from_file",
    "validate_and_compile_rule",
]

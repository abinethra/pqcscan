"""Whole-file regex scanner with offset-based line numbers, capture resolution, and comment awareness."""

from __future__ import annotations

import fnmatch
import io
import re
import tokenize
from collections.abc import Sequence
from functools import lru_cache
from pathlib import Path

from pqcscan.models import Confidence, FileContext, Finding, QuantumStatus, Rule, Severity

MAX_SNIPPET_LENGTH = 240

PQC_IGNORE_RE = re.compile(r"pqc-ignore(?:\s*:\s*(?P<ids>[A-Za-z0-9_,\-\s]+))?", re.IGNORECASE)

CURVE_KEY_SIZES: dict[str, int] = {
    "secp192r1": 192,
    "prime192v1": 192,
    "p-192": 192,
    "p192": 192,
    "secp224r1": 224,
    "p-224": 224,
    "p224": 224,
    "secp256r1": 256,
    "prime256v1": 256,
    "secp256k1": 256,
    "p-256": 256,
    "p256": 256,
    "curve25519": 256,
    "x25519": 256,
    "ed25519": 256,
    "secp384r1": 384,
    "p-384": 384,
    "p384": 384,
    "x448": 448,
    "ed448": 448,
    "secp521r1": 521,
    "p-521": 521,
    "p521": 521,
}

_C_STYLE_EXTENSIONS = frozenset({".js", ".ts", ".mjs", ".cjs", ".java", ".kt", ".go"})
_HASH_COMMENT_EXTENSIONS = frozenset({".py", ".yaml", ".yml", ".conf", ".cfg", ".ini", ".toml", ".env"})
_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)


@lru_cache(maxsize=256)
def _compile_path_glob(glob_pattern: str) -> re.Pattern[str]:
    """Translate a POSIX glob pattern (supporting **) into a compiled regex."""
    parts: list[str] = ["^"]
    i = 0
    n = len(glob_pattern)
    while i < n:
        ch = glob_pattern[i]
        if ch == "*":
            if i + 1 < n and glob_pattern[i + 1] == "*":
                if i + 2 < n and glob_pattern[i + 2] == "/":
                    parts.append("(?:.*/)?")
                    i += 3
                else:
                    parts.append(".*")
                    i += 2
            else:
                parts.append("[^/]*")
                i += 1
        elif ch == "?":
            parts.append("[^/]")
            i += 1
        else:
            parts.append(re.escape(ch))
            i += 1
    parts.append("$")
    return re.compile("".join(parts))


def matches_file_globs(rel_path: str, filename: str, file_globs: Sequence[str]) -> bool:
    """Return True if a relative POSIX path or filename matches any rule glob."""
    rel_posix = rel_path.replace("\\", "/").lstrip("./")
    for glob in file_globs:
        if "/" in glob:
            if _compile_path_glob(glob).match(rel_posix):
                return True
        else:
            if fnmatch.fnmatchcase(filename, glob):
                return True
    return False


def _line_and_bounds_from_offset(content: str, offset: int) -> tuple[int, int, int]:
    """Return (1-based line number, line start offset, line end offset) for a char offset."""
    line_num = content.count("\n", 0, offset) + 1
    line_start = content.rfind("\n", 0, offset) + 1
    line_end = content.find("\n", offset)
    if line_end == -1:
        line_end = len(content)
    return line_num, line_start, line_end


def _extract_snippet(content: str, match: re.Match[str], line_start: int, line_end: int) -> str:
    """Extract a clean single-line snippet for the match."""
    line_text = content[line_start:line_end].strip()
    if not line_text:
        line_text = " ".join(match.group(0).split())
    if len(line_text) > MAX_SNIPPET_LENGTH:
        return line_text[: MAX_SNIPPET_LENGTH - 3] + "..."
    return line_text


def _has_pqc_ignore(line_text: str, prev_line_text: str, rule_id: str) -> bool:
    """Check whether current or immediately preceding line suppresses this rule via pqc-ignore."""
    for candidate in (line_text, prev_line_text):
        ignore_match = PQC_IGNORE_RE.search(candidate)
        if not ignore_match:
            continue
        ids_raw = ignore_match.group("ids")
        if not ids_raw or not ids_raw.strip():
            return True
        ignored_ids = {item.strip().upper() for item in ids_raw.split(",") if item.strip()}
        if rule_id.upper() in ignored_ids:
            return True
    return False


def _compute_line_offsets(content: str) -> list[int]:
    """Return 0-based start character offset for each 1-based line number (index 0 unused)."""
    offsets = [0, 0]
    idx = 0
    while True:
        nl = content.find("\n", idx)
        if nl == -1:
            break
        offsets.append(nl + 1)
        idx = nl + 1
    return offsets


def _python_comment_spans(content: str) -> list[tuple[int, int]]:
    """Collect character spans of Python # comments and standalone docstrings."""
    line_offsets = _compute_line_offsets(content)
    spans: list[tuple[int, int]] = []
    statement_start_tokens = {
        tokenize.ENCODING,
        tokenize.NEWLINE,
        tokenize.NL,
        tokenize.INDENT,
        tokenize.DEDENT,
        tokenize.COMMENT,
    }
    prev_tok_type: int | None = None
    try:
        tokens = tokenize.generate_tokens(io.StringIO(content).readline)
        for tok in tokens:
            is_docstring = (
                tok.type == tokenize.STRING
                and tok.string.startswith(('"""', "'''"))
                and (prev_tok_type is None or prev_tok_type in statement_start_tokens)
            )
            if tok.type == tokenize.COMMENT or is_docstring:
                s_line, s_col = tok.start
                e_line, e_col = tok.end
                if s_line < len(line_offsets) and e_line < len(line_offsets):
                    spans.append((line_offsets[s_line] + s_col, line_offsets[e_line] + e_col))
            if tok.type not in (tokenize.NL, tokenize.COMMENT):
                prev_tok_type = tok.type
    except (tokenize.TokenError, IndentationError):
        for line_no in range(1, len(line_offsets)):
            start = line_offsets[line_no]
            end = line_offsets[line_no + 1] - 1 if line_no + 1 < len(line_offsets) else len(content)
            line_text = content[start:end]
            hash_pos = line_text.find("#")
            if hash_pos != -1:
                spans.append((start + hash_pos, end))
    return spans


def _c_style_comment_spans(content: str) -> list[tuple[int, int]]:
    """Collect character spans for /* ... */ block comments and // line comments."""
    spans: list[tuple[int, int]] = [
        (m.start(), m.end()) for m in _BLOCK_COMMENT_RE.finditer(content)
    ]

    # Scan line-by-line for // comments outside string literals
    pos = 0
    for line in content.splitlines(keepends=True):
        in_single = False
        in_double = False
        escaped = False
        i = 0
        n = len(line)
        while i < n:
            ch = line[i]
            if escaped:
                escaped = False
                i += 1
                continue
            if ch == "\\" and (in_single or in_double):
                escaped = True
                i += 1
                continue
            if ch == "'" and not in_double:
                in_single = not in_single
            elif ch == '"' and not in_single:
                in_double = not in_double
            elif ch == "/" and not in_single and not in_double and i + 1 < n and line[i + 1] == "/":
                spans.append((pos + i, pos + n))
                break
            i += 1
        pos += n
    return spans


def _hash_comment_spans(content: str) -> list[tuple[int, int]]:
    """Collect character spans for # comments outside quoted strings."""
    spans: list[tuple[int, int]] = []
    pos = 0
    for line in content.splitlines(keepends=True):
        in_single = False
        in_double = False
        escaped = False
        for i, ch in enumerate(line):
            if escaped:
                escaped = False
                continue
            if ch == "\\" and (in_single or in_double):
                escaped = True
                continue
            if ch == "'" and not in_double:
                in_single = not in_single
            elif ch == '"' and not in_single:
                in_double = not in_double
            elif ch == "#" and not in_single and not in_double:
                spans.append((pos + i, pos + len(line)))
                break
        pos += len(line)
    return spans


def _collect_comment_spans(content: str, suffix: str, filename: str) -> list[tuple[int, int]]:
    """Return comment spans appropriate for the file type."""
    if suffix == ".py":
        return _python_comment_spans(content)
    if suffix in _C_STYLE_EXTENSIONS:
        return _c_style_comment_spans(content)
    if suffix in _HASH_COMMENT_EXTENSIONS or "sshd_config" in filename:
        return _hash_comment_spans(content)
    return []


def _offset_in_spans(offset: int, spans: list[tuple[int, int]]) -> bool:
    return any(start <= offset < end for start, end in spans)


def _resolve_key_size(rule: Rule, groupdict: dict[str, str | None]) -> int | None:
    """Resolve key size in bits from named capture groups ('key_size' or 'curve')."""
    raw_size = groupdict.get("key_size")
    if raw_size is not None and raw_size.isdigit():
        return int(raw_size)

    raw_curve = groupdict.get("curve")
    if raw_curve:
        return CURVE_KEY_SIZES.get(raw_curve.strip().lower())

    return rule.key_size


def _default_severity(status: QuantumStatus) -> Severity:
    if status is QuantumStatus.SHOR_BROKEN:
        return Severity.HIGH
    if status is QuantumStatus.GROVER_WEAKENED:
        return Severity.MEDIUM
    return Severity.INFO


def scan_content_with_rules(
    content: str,
    rel_path: str,
    file_context: FileContext,
    rules: Sequence[Rule],
) -> list[Finding]:
    """Scan whole-file text content against matching rules using re.finditer."""
    filename = Path(rel_path).name
    suffix = Path(rel_path).suffix.lower()

    applicable_rules = [
        rule for rule in rules if matches_file_globs(rel_path, filename, rule.file_globs)
    ]
    if not applicable_rules:
        return []

    comment_spans: list[tuple[int, int]] | None = None
    findings: list[Finding] = []

    for rule in applicable_rules:
        if rule.compiled_requires_pattern is not None:
            if rule.compiled_requires_pattern.search(content) is None:
                continue

        for match in rule.compiled_pattern.finditer(content):
            line_num, line_start, line_end = _line_and_bounds_from_offset(content, match.start())
            line_text = content[line_start:line_end]

            prev_line_text = ""
            if line_start > 1:
                prev_end = line_start - 1
                prev_start = content.rfind("\n", 0, prev_end) + 1
                prev_line_text = content[prev_start:prev_end]

            if _has_pqc_ignore(line_text, prev_line_text, rule.id):
                continue

            if comment_spans is None:
                comment_spans = _collect_comment_spans(content, suffix, filename)

            in_comment = _offset_in_spans(match.start(), comment_spans)
            confidence = Confidence.LOW if in_comment else rule.confidence

            groupdict = match.groupdict()
            captured_alg = groupdict.get("alg")
            algorithm = rule.resolve_algorithm(captured_alg)
            purpose = rule.resolve_purpose(captured_alg)
            key_size = _resolve_key_size(rule, groupdict)
            snippet = _extract_snippet(content, match, line_start, line_end)

            findings.append(
                Finding(
                    rule_id=rule.id,
                    file=rel_path,
                    line=line_num,
                    snippet=snippet,
                    algorithm=algorithm,
                    key_size=key_size,
                    purpose=purpose,
                    status=rule.status,
                    severity=_default_severity(rule.status),
                    confidence=confidence,
                    file_context=file_context,
                    nist_level=rule.target_nist_category,
                    remediation=rule.remediation,
                    score=0,
                    score_breakdown={},
                )
            )

    return findings

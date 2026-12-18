"""End-to-end CLI tests using Typer's CliRunner."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from pqcscan.cli import app

runner = CliRunner()

REPO_ROOT = Path(__file__).resolve().parent.parent
SAMPLE_REPO = REPO_ROOT / "sample_vulnerable_repo"


def test_rules_command_lists_loaded_rules() -> None:
    result = runner.invoke(app, ["rules"], env={"COLUMNS": "200"})
    assert result.exit_code == 0
    assert "PY-CRYPTOGRAPHY-RSA" in result.stdout
    assert "HYBRID-X25519MLKEM768" in result.stdout
    assert "PQC-QUANTUM-SAFE-NIST" in result.stdout


def test_scan_table_format_succeeds() -> None:
    result = runner.invoke(
        app,
        ["scan", str(SAMPLE_REPO), "--format", "table"],
        env={"COLUMNS": "200"},
    )
    assert result.exit_code == 0
    assert "pqcscan Findings" in result.stdout


def test_scan_json_reports_expected_rules_without_table_fragility() -> None:
    result = runner.invoke(app, ["scan", str(SAMPLE_REPO), "--format", "json"])
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    rule_ids = {item["rule_id"] for item in data["findings"]}
    assert "PY-CRYPTOGRAPHY-RSA" in rule_ids
    assert "HYBRID-X25519MLKEM768" in rule_ids
    assert "PQC-QUANTUM-SAFE-NIST" in rule_ids
    assert "NGINX-SSL-ECDH-CURVE" in rule_ids


def test_scan_json_out_and_mosca_flags(tmp_path: Path) -> None:
    out_file = tmp_path / "out" / "findings.json"
    result = runner.invoke(
        app,
        [
            "scan",
            str(SAMPLE_REPO / "app.py"),
            "--format",
            "json",
            "--out",
            str(out_file),
            "--lifetime-years",
            "20",
            "--migration-years",
            "6",
        ],
    )
    assert result.exit_code == 0
    assert out_file.is_file()

    data = json.loads(out_file.read_text(encoding="utf-8"))
    assert data["mosca"]["data_lifetime_years"] == 20
    assert data["mosca"]["migration_years"] == 6
    assert data["summary"]["total_findings"] == 10
    assert all("score_breakdown" in item for item in data["findings"])


def test_scan_cbom_out_writes_cyclonedx_16(tmp_path: Path) -> None:
    cbom_file = tmp_path / "cbom.json"
    result = runner.invoke(
        app,
        ["scan", str(SAMPLE_REPO / "app.py"), "--format", "cbom", "--out", str(cbom_file)],
    )
    assert result.exit_code == 0
    cbom = json.loads(cbom_file.read_text(encoding="utf-8"))
    assert cbom["bomFormat"] == "CycloneDX"
    assert cbom["specVersion"] == "1.6"
    assert len(cbom["components"]) == 10
    assert cbom["components"][0]["type"] == "cryptographic-asset"


def test_scan_md_out_writes_full_markdown_report(tmp_path: Path) -> None:
    md_file = tmp_path / "report.md"
    result = runner.invoke(
        app,
        ["scan", str(SAMPLE_REPO), "--format", "md", "--out", str(md_file)],
    )
    assert result.exit_code == 0
    md = md_file.read_text(encoding="utf-8")
    assert "# PQC Migration Posture Report" in md
    assert "## Summary" in md
    assert "## Severity Table" in md
    assert "## Top 10 Findings" in md
    assert "## Migration Roadmap (Now / Next / Later)" in md
    assert "### Now" in md
    assert "### Next" in md
    assert "### Later" in md


def test_exclude_glob_skips_matching_files(tmp_path: Path) -> None:
    out_file = tmp_path / "filtered.json"
    result = runner.invoke(
        app,
        [
            "scan",
            str(SAMPLE_REPO),
            "--format",
            "json",
            "--exclude",
            "*.js",
            "--exclude",
            "*.java",
            "--out",
            str(out_file),
        ],
    )
    assert result.exit_code == 0
    files = {item["file"] for item in json.loads(out_file.read_text(encoding="utf-8"))["findings"]}
    assert "auth.js" not in files
    assert "KeyService.java" not in files
    assert "app.py" in files


def test_custom_rules_directory(tmp_path: Path) -> None:
    rules_dir = tmp_path / "custom_rules"
    rules_dir.mkdir()
    (rules_dir / "custom.yaml").write_text(
        'version: "1.0"\n'
        "rules:\n"
        '  - id: "CUSTOM-RSA"\n'
        '    description: "Custom rule"\n'
        '    file_globs: ["*.py"]\n'
        '    pattern: "LEGACY_RSA"\n'
        '    algorithm: "RSA"\n'
        '    purpose: "signature"\n'
        '    status: "shor_broken"\n'
        "    key_size: null\n"
        '    confidence: "high"\n'
        '    remediation: "Use ML-DSA"\n'
        "    target_nist_category: 3\n",
        encoding="utf-8",
    )
    target_file = tmp_path / "demo.py"
    target_file.write_text('MODE = "LEGACY_RSA"\n', encoding="utf-8")

    out_file = tmp_path / "custom.json"
    result = runner.invoke(
        app,
        [
            "scan",
            str(target_file),
            "--rules",
            str(rules_dir),
            "--format",
            "json",
            "--out",
            str(out_file),
        ],
    )
    assert result.exit_code == 0
    findings = json.loads(out_file.read_text(encoding="utf-8"))["findings"]
    assert len(findings) == 1
    assert findings[0]["rule_id"] == "CUSTOM-RSA"


def test_fail_on_exit_codes_and_out_file_preserved(tmp_path: Path) -> None:
    # Critical finding triggers exit code 1 for --fail-on critical and still writes --out
    fail_out = tmp_path / "fail.json"
    res_fail = runner.invoke(
        app,
        [
            "scan",
            str(SAMPLE_REPO / "nginx.conf"),
            "--format",
            "json",
            "--out",
            str(fail_out),
            "--fail-on",
            "critical",
        ],
    )
    assert res_fail.exit_code == 1
    assert fail_out.is_file()

    # Medium-only finding does NOT trigger --fail-on critical
    jwt_only = tmp_path / "jwt.py"
    jwt_only.write_text('ALG = {"alg": "RS256"}\n', encoding="utf-8")
    res_pass_threshold = runner.invoke(
        app,
        ["scan", str(jwt_only), "--format", "json", "--fail-on", "critical"],
    )
    assert res_pass_threshold.exit_code == 0

    # Compliant quantum-safe file exits 0 even with --fail-on low
    res_compliant = runner.invoke(
        app,
        ["scan", str(SAMPLE_REPO / "compliant_mlkem.py"), "--format", "json", "--fail-on", "low"],
    )
    assert res_compliant.exit_code == 0

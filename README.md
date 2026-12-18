# pqcscan

Static post-quantum cryptography (PQC) scanner for source code, infrastructure configs, and X.509 certificates. Detects quantum-vulnerable algorithms (RSA, ECC/ECDSA/ECDH, DH, DSA, AES-128), computes an explainable 0–100 migration priority score, and exports CycloneDX 1.6 CBOMs and Markdown roadmaps via CLI or Streamlit.

## Install

Requires **Python 3.11+**.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pytest -v
```

## CLI Usage

```bash
# Scan the included sample repository and print a Rich table
pqcscan scan sample_vulnerable_repo --format table

# Export a CycloneDX 1.6 CBOM
pqcscan scan sample_vulnerable_repo --format cbom --out cbom.json

# Export a Markdown posture report with custom Mosca parameters and exclusions
pqcscan scan ./my-repo \
  --format md \
  --out report.md \
  --exclude "*.test.ts" \
  --exclude "vendor/*" \
  --lifetime-years 15 \
  --migration-years 5

# Fail CI (exit code 1) if any High or Critical finding is detected
pqcscan scan ./my-repo --format json --out findings.json --fail-on high

# Use a custom YAML rules directory
pqcscan scan ./my-repo --rules ./custom_rules

# List all loaded detection rules
pqcscan rules
```

## Streamlit Web App

```bash
streamlit run src/pqcscan/app.py
```

Supports scanning a local path or safely extracting an uploaded `.zip` archive, live Mosca re-scoring sliders, Altair charts, a filterable snippet & breakdown inspector, a Now / Next / Later roadmap tab, and one-click `cbom.json` / Markdown downloads.

## How Scoring Works (0–100)

Each finding is scored deterministically using `src/pqcscan/policy.yaml`. Findings classified as `quantum_safe` or `hybrid` always score **0** (`Info`). For all other findings, `score` equals the clamped sum of `score_breakdown`:

| Factor | Key in `score_breakdown` | Effect / Range | Notes |
| --- | --- | --- | --- |
| Quantum status | `status_base` | `15` (`shor_broken`), `5` (`grover_weakened` / `info`) | Shor-broken asymmetric crypto carries the highest base risk |
| Purpose | `purpose` | `35` KEX, `32` encryption, `26` long-lived sig, `22` sig, `16` session sig, `12` hash, `5` hygiene | Prioritizes Harvest-Now-Decrypt-Later targets over short-lived tokens |
| Exposure | `exposure` | `+15` infra/cert, `+12` config, `+8` source, `-15` test, `-25` docs | Inferred from file path (`file_context`) |
| Key strength | `key_strength` | `+15` below threshold, `+8` at/unknown, `+4` above, `+5` AES-128 | Flags weak classical sizes (`<2048` RSA/DH, `<256` ECC) |
| Mosca theorem | `mosca` | `0` to `15` | Based on `(data_lifetime_years + migration_years) - (quantum_arrival_year - reference_year)` |
| Policy deadlines | `policy_deadline` | `0` to `16` | Proximity to NIST IR 8547 (`2030` deprecate / `2035` disallow) and CNSA 2.0 (`2025`–`2035`) |
| Confidence | `confidence_adjustment` | `×1.0` high, `×0.8` medium, `×0.3` low | Matches inside comments drop to `low` confidence |
| Clamping | `clamp_adjustment` | Only when clamped to `[0, 100]` | Keeps `sum(score_breakdown.values()) == score` |

**Severity Labels:** `Critical` (80–100), `High` (60–79), `Medium` (30–59), `Low` (0–29), `Info` (`quantum_safe`, `hybrid`, or informational hygiene).

## CycloneDX 1.6 CBOM Fields

Exports valid CycloneDX 1.6 JSON (`bomFormat: "CycloneDX"`, `specVersion: "1.6"`):

- **`metadata`**: UTC `timestamp`, `tools.components` (`pqcscan` + version), and target `component`.
- **`components[]`** (`type: "cryptographic-asset"`):
  - `bom-ref` & `name` (e.g., `RSA-2048`, `X25519MLKEM768`)
  - `cryptoProperties.assetType`: `"certificate"` for X.509 certs, `"algorithm"` otherwise
  - `cryptoProperties.algorithmProperties`: `primitive` (`kem`, `signature`, `pke`, `block-cipher`, `key-agree`), `cryptoFunctions`, optional `parameterSetIdentifier` (bits), and `nistQuantumSecurityLevel` (`1`, `2`, `3`, or `5`)
  - `evidence.occurrences[]`: `location` (file path), `line`, and `additionalContext` (snippet)
  - `properties[]`: `pqcscan:rule_id`, `pqcscan:purpose`, `pqcscan:status`, `pqcscan:severity`, `pqcscan:confidence`, `pqcscan:file_context`, `pqcscan:priority_score`, `pqcscan:score_breakdown`, `pqcscan:remediation`

## Adding a Rule

Add a `.yaml` file under `src/pqcscan/rules/` (or pass `--rules <dir>`). Capture groups `alg`, `key_size`, and `curve` automatically populate `Finding` fields, with case-insensitive `algorithm_map` / `purpose_map` lookups and rule defaults as fallback:

```yaml
version: "1.0"
rules:
  - id: "CUSTOM-EXAMPLE-RSA"
    description: "Detects custom internal RSA key helper."
    file_globs: ["*.py"]
    requires_pattern: 'import\s+internal_crypto'
    pattern: 'internal_crypto\.make_rsa\(\s*(?P<key_size>\d+)'
    flags: []
    algorithm: "RSA"
    purpose: "signature"
    status: "shor_broken"
    key_size: null
    confidence: "high"
    remediation: "Migrate to ML-DSA-65 (FIPS 204)"
    target_nist_category: 3
```

Verify custom rules load cleanly with `pqcscan rules --rules ./custom_rules`.

## Limitations

- **Static analysis only**: Scans source files, configs, and certificate files on disk; it has **no visibility into runtime cryptography** (live TLS handshakes, negotiated cipher suites, dynamically loaded providers, or HSM/KMS configurations).
- **Regex heuristics & false positives**: Pattern matching can miss obfuscated/abstracted wrappers or match string literals/examples. Matches inside comments are downgraded to `confidence=low`, and specific lines can be suppressed with `# pqc-ignore` (or `// pqc-ignore`).
- **Private keys are never read**: `.key`, `.p12`, `.pfx`, `.jks`, and `privkey*.pem` files are flagged strictly by filename without opening or inspecting key contents.

## Demo

### CLI Table Scan (`pqcscan scan sample_vulnerable_repo`)

![CLI Table Scan output](public/assets/aistudio/Screenshot_From_2026-12-18_20-56-20_58d9e87a.png)

### Streamlit Dashboard & Overview Charts

![Streamlit Dashboard and Charts Overview](public/assets/aistudio/Screenshot_From_2026-12-18_20-24-29_4008e4ad.png)

### Now / Next / Later Migration Roadmap

![Now Next Later Migration Roadmap](public/assets/aistudio/Screenshot_From_2026-12-18_20-59-59_fbffffef.png)

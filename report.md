# PQC Migration Posture Report

## Summary

- **Target**: `sample_vulnerable_repo`
- **Generated**: 2026-12-18 15:16 UTC
- **Total Findings**: 37 (30 require action / review, 7 quantum-safe or hybrid)
- **Highest Priority Score**: 95 / 100
- **Average Actionable Score**: 73.4 / 100
- **Mosca Inputs**: data lifetime `10y`, migration `5y`, quantum arrival `2033`
- **Policy Benchmarks**: NIST IR 8547 (deprecate `2030`, disallow `2035`) and NSA CNSA 2.0 (2025–2035 milestones)

## Severity Table

| Severity | Score Range | Count | Share |
| --- | --- | ---: | ---: |
| Critical | 80–100 | 11 | 29.7% |
| High | 60–79 | 14 | 37.8% |
| Medium | 30–59 | 3 | 8.1% |
| Low | 1–29 | 1 | 2.7% |
| Info | 0 / Info | 8 | 21.6% |

## Top 10 Findings

| # | Score | Severity | Location | Algorithm | Purpose | Status | Confidence | Score Breakdown | Remediation |
| ---: | ---: | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 95 | Critical | `nginx.conf:8` | ECDHE | key_exchange | shor_broken | high | status_base=15, purpose=+35, exposure=+12, key_strength=+8, mosca=+13, policy_deadline=+12 | Configure ssl_ecdh_curve X25519MLKEM768:X25519:secp384r1 with OpenSSL 3.5+ |
| 2 | 95 | Critical | `sshd_config:5` | ECDH/DH | key_exchange | shor_broken | high | status_base=15, purpose=+35, exposure=+12, key_strength=+8, mosca=+13, policy_deadline=+12 | Enable mlkem768x25519-sha256 or sntrup761x25519-sha512@openssh.com |
| 3 | 91 | Critical | `KeyService.java:14` | ECDH | key_exchange | shor_broken | high | status_base=15, purpose=+35, exposure=+8, key_strength=+8, mosca=+13, policy_deadline=+12 | ML-KEM-768 (FIPS 203) or hybrid X25519MLKEM768 key encapsulation |
| 4 | 91 | Critical | `app.py:13` | DH (2048-bit) | key_exchange | shor_broken | high | status_base=15, purpose=+35, exposure=+8, key_strength=+8, mosca=+13, policy_deadline=+12 | ML-KEM-768 (FIPS 203) for DH or ML-DSA-65 (FIPS 204) for DSA |
| 5 | 91 | Critical | `app.py:15` | X25519 | key_exchange | shor_broken | high | status_base=15, purpose=+35, exposure=+8, key_strength=+8, mosca=+13, policy_deadline=+12 | ML-KEM-768 / X25519MLKEM768 for X25519; ML-DSA-65 (FIPS 204) for Ed25519 |
| 6 | 91 | Critical | `auth.js:10` | ECC | key_exchange | shor_broken | high | status_base=15, purpose=+35, exposure=+8, key_strength=+8, mosca=+13, policy_deadline=+12 | ML-KEM-768 / X25519MLKEM768 for key exchange; ML-DSA-65 (FIPS 204) for Ed25519/Ed448 signatures |
| 7 | 88 | Critical | `KeyService.java:12` | RSA | encryption | shor_broken | high | status_base=15, purpose=+32, exposure=+8, key_strength=+8, mosca=+13, policy_deadline=+12 | ML-KEM-768 (FIPS 203) for key encapsulation paired with AES-256-GCM |
| 8 | 88 | Critical | `app.py:19` | RSA (2048-bit) | encryption | shor_broken | high | status_base=15, purpose=+32, exposure=+8, key_strength=+8, mosca=+13, policy_deadline=+12 | ML-KEM-768 (FIPS 203) for key transport or ML-DSA-65 (FIPS 204) for signing |
| 9 | 84 | Critical | `certs/test_ecdsa_cert.pem:1` | ECDSA (256-bit) | signature | shor_broken | high | status_base=15, purpose=+26, exposure=+15, key_strength=+8, mosca=+8, policy_deadline=+12 | Replace ECDSA certificate with ML-DSA-65 (FIPS 204) or hybrid PQC certificate |
| 10 | 84 | Critical | `certs/test_rsa_cert.pem:1` | RSA (2048-bit) | signature | shor_broken | high | status_base=15, purpose=+26, exposure=+15, key_strength=+8, mosca=+8, policy_deadline=+12 | Replace RSA certificate with ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) when supported by PKI |

## Migration Roadmap (Now / Next / Later)

### Now (Immediate — Critical & High Priority, Score 60–100)

- **ECDHE** (max score **95**, `nginx.conf`): Configure ssl_ecdh_curve X25519MLKEM768:X25519:secp384r1 with OpenSSL 3.5+
- **ECDH/DH** (max score **95**, `sshd_config`): Enable mlkem768x25519-sha256 or sntrup761x25519-sha512@openssh.com
- **ECDH** (max score **91**, `KeyService.java`): ML-KEM-768 (FIPS 203) or hybrid X25519MLKEM768 key encapsulation
- **DH** (max score **91**, `app.py`): ML-KEM-768 (FIPS 203) for DH or ML-DSA-65 (FIPS 204) for DSA
- **X25519** (max score **91**, `app.py`): ML-KEM-768 / X25519MLKEM768 for X25519; ML-DSA-65 (FIPS 204) for Ed25519
- **ECC** (max score **91**, `auth.js`): ML-KEM-768 / X25519MLKEM768 for key exchange; ML-DSA-65 (FIPS 204) for Ed25519/Ed448 signatures
- **RSA** (max score **88**, `KeyService.java`): ML-KEM-768 (FIPS 203) for key encapsulation paired with AES-256-GCM
- **RSA** (max score **88**, `app.py`): ML-KEM-768 (FIPS 203) for key transport or ML-DSA-65 (FIPS 204) for signing
- **ECDSA** (max score **84**, `certs/test_ecdsa_cert.pem`): Replace ECDSA certificate with ML-DSA-65 (FIPS 204) or hybrid PQC certificate
- **RSA** (max score **84**, `certs/test_rsa_cert.pem`): Replace RSA certificate with ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) when supported by PKI
- **RSA/ECDSA** (max score **81**, `sshd_config`): No standard PQ host key in OpenSSH yet; plan ML-DSA when supported. Rotating to ed25519 is still quantum-vulnerable.
- **RSA** (max score **73**, `KeyService.java`): ML-KEM (FIPS 203) for DH/ECDH or ML-DSA / SLH-DSA (FIPS 204/205) for signatures
- **ECC** (max score **73**, `KeyService.java`): ML-KEM (FIPS 203) for DH/ECDH or ML-DSA / SLH-DSA (FIPS 204/205) for signatures
- **RSA** (max score **73**, `KeyService.java`): ML-DSA-65 (FIPS 204) or SLH-DSA (FIPS 205) via JCA PQC provider / BouncyCastle
- **RSA** (max score **73**, `app.py`, `gen_test_certs.py`): ML-DSA (FIPS 204) for signatures or ML-KEM (FIPS 203) for key encapsulation
- **ECDSA** (max score **73**, `app.py`, `gen_test_certs.py`): ML-DSA-65 (FIPS 204) or hybrid ECDSA+ML-DSA
- **DSA** (max score **73**, `app.py`): ML-KEM-768 (FIPS 203) for DH or ML-DSA-65 (FIPS 204) for DSA
- **Ed25519** (max score **73**, `app.py`): ML-KEM-768 / X25519MLKEM768 for X25519; ML-DSA-65 (FIPS 204) for Ed25519
- **RSA** (max score **73**, `auth.js`): ML-DSA-65 (FIPS 204) for signatures or ML-KEM-768 (FIPS 203) for key exchange
- **Ed25519** (max score **73**, `auth.js`): ML-KEM-768 / X25519MLKEM768 for key exchange; ML-DSA-65 (FIPS 204) for Ed25519/Ed448 signatures
- **RSA** (max score **73**, `crypto_util.go`): ML-KEM via standard library crypto/mlkem for key exchange; ML-DSA via cloudflare/circl for signatures
- **ECDSA** (max score **73**, `crypto_util.go`): ML-DSA via cloudflare/circl (or SLH-DSA via cloudflare/circl for stateless hash-based signatures)
- **ECC** (max score **69**, `app.py`): ML-DSA-65 (FIPS 204) for signatures or ML-KEM-768 (FIPS 203) for key exchange

### Next (Near-Term — Medium Priority, Score 30–59, Pre-2030 Deprecation)

- **RSA** (max score **54**, `auth.js`): Plan migration to ML-DSA (FIPS 204) JOSE/COSE post-quantum signature profiles
- **ECDSA** (max score **54**, `auth.js`): Plan migration to ML-DSA (FIPS 204) JOSE/COSE post-quantum signature profiles
- **AES-128** (max score **48**, `app.py`): Upgrade to AES-256-GCM or ChaCha20-Poly1305 for 128-bit post-quantum security

### Later (Monitoring & Lifecycle Hygiene — Low / Info, Score <30)

- **RSA** (max score **24**, `app.py`): ML-DSA (FIPS 204) for signatures or ML-KEM (FIPS 203) for key encapsulation
- **TLS-Legacy-Protocol** (max score **24**, `nginx.conf`): Prefer TLSv1.3 exclusively where clients allow to guarantee hybrid ML-KEM key-share support

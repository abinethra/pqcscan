"""Generate throwaway self-signed RSA and ECDSA test certificates (fake data only)."""

from __future__ import annotations

import datetime as dt
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID


def _build_self_signed_cert(
    private_key: rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey,
    common_name: str,
) -> x509.Certificate:
    now = dt.datetime.now(dt.timezone.utc)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "XX"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Fake Test Lab (Do Not Trust)"),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=30))
        .sign(private_key=private_key, algorithm=hashes.SHA256())
    )


def generate_test_certs(output_dir: Path | None = None) -> tuple[Path, Path]:
    """Write throwaway RSA-2048 and ECDSA-P256 self-signed PEM certificates."""
    out = output_dir or (Path(__file__).resolve().parent / "certs")
    out.mkdir(parents=True, exist_ok=True)

    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_cert = _build_self_signed_cert(rsa_key, "fake-rsa.example.invalid")
    rsa_cert_path = out / "test_rsa_cert.pem"
    rsa_cert_path.write_bytes(rsa_cert.public_bytes(serialization.Encoding.PEM))

    ec_key = ec.generate_private_key(ec.SECP256R1())
    ec_cert = _build_self_signed_cert(ec_key, "fake-ecdsa.example.invalid")
    ec_cert_path = out / "test_ecdsa_cert.pem"
    ec_cert_path.write_bytes(ec_cert.public_bytes(serialization.Encoding.PEM))

    return rsa_cert_path, ec_cert_path


if __name__ == "__main__":
    rsa_path, ecdsa_path = generate_test_certs()
    print(f"Generated throwaway test certs: {rsa_path}, {ecdsa_path}")

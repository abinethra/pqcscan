"""Sample vulnerable Python cryptography usage (fake test fixtures only)."""

from Crypto.PublicKey import ECC, RSA
from cryptography.hazmat.primitives.asymmetric import dh, dsa, ec, ed25519, rsa, x25519

CIPHER_SUITE = "AES-128-GCM"


def generate_classical_keys() -> None:
    # Cryptography library classical asymmetric primitives
    _rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    _ec_key = ec.generate_private_key(ec.SECP256R1())
    _dh_params = dh.generate_parameters(generator=2, key_size=2048)
    _dsa_key = dsa.generate_private_key(key_size=2048)
    _x25519_key = x25519.X25519PrivateKey.generate()
    _ed25519_key = ed25519.Ed25519PrivateKey.generate()

    # PyCryptodome classical asymmetric primitives
    _dome_rsa = RSA.generate(2048)
    _dome_ecc = ECC.generate(curve="P-384")

    # Commented legacy call (should be flagged with confidence=low)
    # rsa.generate_private_key(public_exponent=65537, key_size=1024)

    # Explicitly suppressed test fixture call
    _ignored = rsa.generate_private_key(public_exponent=65537, key_size=2048)  # pqc-ignore

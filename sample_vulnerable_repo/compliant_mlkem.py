"""Quantum-safe sample module using liboqs, NIST PQC algorithms, and hybrid TLS group."""

import oqs

HYBRID_TLS_GROUP = "X25519MLKEM768"
SYMMETRIC_AEAD = "AES-256-GCM"


def encapsulate_shared_secret() -> tuple[bytes, bytes]:
    with oqs.KeyEncapsulation("ML-KEM-768") as kem:
        public_key = kem.generate_keypair()
        ciphertext, shared_secret = kem.encap_secret(public_key)
        return ciphertext, shared_secret


def sign_payload(message: bytes) -> tuple[bytes, bytes]:
    with oqs.Signature("ML-DSA-65") as signer:
        public_key = signer.generate_keypair()
        signature = signer.sign(message)
        return public_key, signature

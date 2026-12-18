"""False-positive regression sample: comments and prose only, no real crypto calls.

We don't use RSA, ECDSA, Diffie-Hellman, or weak symmetric ciphers in this module.
"""

# We don't use RSA or Elliptic Curve keys here; this is purely a documentation placeholder.
# Example discussion: migrating away from RS256 and TLSv1.2 toward post-quantum standards.

ALGORITHM_NOTES = {
    "policy": "We don't use RSA in new services.",
    "status": "placeholder-only",
}

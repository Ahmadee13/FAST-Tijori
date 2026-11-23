from __future__ import annotations

import os

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

PRIVATE_KEY_AAD = b"sdms-private-key"

_NONCE_BYTES = 12
RSA_KEY_SIZE = 2048


def generate_rsa_private_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=RSA_KEY_SIZE)


def public_key_der(private_key: rsa.RSAPrivateKey) -> bytes:
    return private_key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def encrypt_private_key(private_key: rsa.RSAPrivateKey, kek: bytes) -> bytes:
    der = private_key.private_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    nonce = os.urandom(_NONCE_BYTES)
    return nonce + AESGCM(kek).encrypt(nonce, der, PRIVATE_KEY_AAD)


def decrypt_private_key(blob: bytes, kek: bytes) -> rsa.RSAPrivateKey:
    der = AESGCM(kek).decrypt(
        blob[:_NONCE_BYTES], blob[_NONCE_BYTES:], PRIVATE_KEY_AAD
    )
    private_key = serialization.load_der_private_key(der, password=None)
    if not isinstance(private_key, rsa.RSAPrivateKey):
        raise ValueError("stored key is not an RSA private key")
    return private_key

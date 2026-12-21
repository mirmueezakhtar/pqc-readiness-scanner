import hashlib
from cryptography.hazmat.primitives.asymmetric import rsa, ec


def make_keys():
    signing = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    legacy = rsa.generate_private_key(public_exponent=65537,
                                      key_size=1024)
    session = ec.generate_private_key(ec.SECP256R1())
    return signing, legacy, session


def password_fingerprint(pw: str) -> str:
    return hashlib.md5(pw.encode()).hexdigest()


def file_id(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

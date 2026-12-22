"""Detection rules.

risk:
  quantum   broken by a large quantum computer (Shor): RSA, ECC, DH. Plan migration.
  weak      already weak today (MD5, SHA-1, DES, RC4, small keys). Fix now.
  ready     post-quantum algorithms that are in use already. Not a problem, only counted.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

MIGRATION = {
    "RSA": "Key exchange: ML-KEM (FIPS 203), hybrid X25519MLKEM768 in TLS. Signatures: ML-DSA (FIPS 204) or SLH-DSA (FIPS 205).",
    "ECDSA": "Signatures: ML-DSA (FIPS 204); keep ECDSA in a hybrid during transition.",
    "ECDH": "Key exchange: ML-KEM (FIPS 203) or hybrid X25519MLKEM768.",
    "Ed25519": "Signatures: ML-DSA (FIPS 204); Ed25519 is fine against classical attackers but not quantum ones.",
    "X25519": "Use the hybrid X25519MLKEM768 group so sessions stay safe if ECC breaks.",
    "DH": "Key exchange: ML-KEM (FIPS 203).",
    "DSA": "Signatures: ML-DSA (FIPS 204). DSA is also deprecated by FIPS 186-5.",
    "MD5": "Use SHA-256 or SHA-3. MD5 collisions are practical today.",
    "SHA-1": "Use SHA-256 or SHA-3. SHA-1 collisions are practical today.",
    "DES": "Use AES-256-GCM.",
    "3DES": "Use AES-256-GCM (3DES is limited to 64-bit blocks, Sweet32).",
    "RC4": "Use AES-GCM or ChaCha20-Poly1305.",
    "AES-128": "Grover halves the key strength; AES-256 keeps a comfortable margin.",
    "ECB": "Use an AEAD mode such as GCM. ECB leaks patterns.",
}


@dataclass(frozen=True)
class Rule:
    id: str
    algorithm: str
    risk: str          # quantum | weak
    severity: str      # high | medium | low
    primitive: str     # CycloneDX: pke, signature, key-agree, hash, block-cipher, stream-cipher
    pattern: re.Pattern
    languages: tuple[str, ...] = ()   # empty = any text file


def R(id, alg, risk, sev, prim, pat, langs=()):
    return Rule(id, alg, risk, sev, prim, re.compile(pat, re.I), tuple(langs))


PY, JS, JAVA, GO, CS = ("python",), ("javascript",), ("java",), ("go",), ("csharp",)

RULES: list[Rule] = [
    # RSA
    R("rsa-python", "RSA", "quantum", "high", "pke", r"\brsa\.generate_private_key\b|\bRSA\.generate\(|\bfrom\s+Crypto\.PublicKey\s+import\s+RSA\b|\bPKCS1_OAEP\b|\brsa\.newkeys\(", PY),
    R("rsa-js", "RSA", "quantum", "high", "pke", r"generateKeyPair(?:Sync)?\(\s*['\"]rsa|name:\s*['\"]RSA-(?:OAEP|PSS)|RSASSA-PKCS1-v1_5|publicEncrypt\(", JS),
    R("rsa-java", "RSA", "quantum", "high", "pke", r"KeyPairGenerator\.getInstance\(\s*\"RSA\"|Cipher\.getInstance\(\s*\"RSA|Signature\.getInstance\(\s*\"\w*withRSA", JAVA),
    R("rsa-go", "RSA", "quantum", "high", "pke", r"\brsa\.(GenerateKey|EncryptOAEP|EncryptPKCS1v15|SignPKCS1v15|SignPSS)\b", GO),
    R("rsa-cs", "RSA", "quantum", "high", "pke", r"\bRSA\.Create\(|\bnew\s+RSACryptoServiceProvider\b|\bRSACng\b", CS),
    R("rsa-config", "RSA", "quantum", "medium", "pke", r"\bssh-rsa\b|-----BEGIN RSA (?:PRIVATE|PUBLIC) KEY-----|\bkeyAlgorithm\s*[:=]\s*['\"]?RSA\b|openssl\s+genrsa\b"),
    # ECC
    R("ecdsa-python", "ECDSA", "quantum", "high", "signature", r"\bec\.generate_private_key\b|\bec\.ECDSA\(|\bfrom\s+ecdsa\s+import\b|\bECC\.generate\(", PY),
    R("ecdsa-js", "ECDSA", "quantum", "high", "signature", r"generateKeyPair(?:Sync)?\(\s*['\"]ec['\"]|name:\s*['\"]ECDSA|\belliptic\b.*\bec\(", JS),
    R("ecdsa-java", "ECDSA", "quantum", "high", "signature", r"KeyPairGenerator\.getInstance\(\s*\"EC\"|Signature\.getInstance\(\s*\"\w*withECDSA", JAVA),
    R("ecdsa-go", "ECDSA", "quantum", "high", "signature", r"\becdsa\.(GenerateKey|Sign|SignASN1)\b", GO),
    R("ecdsa-cs", "ECDSA", "quantum", "high", "signature", r"\bECDsa\.Create\(|\bECDsaCng\b", CS),
    R("ecdh-any", "ECDH", "quantum", "high", "key-agree", r"(?-i:\bECDHE?\b)|createECDH\(|\bec\.ECDH\(|\becdh\.P(256|384|521)\(|KeyAgreement\.getInstance\(\s*\"ECDH"),
    R("x25519", "X25519", "quantum", "medium", "key-agree", r"\bX25519(PrivateKey)?\b|\bcurve25519\b"),
    R("ed25519", "Ed25519", "quantum", "medium", "signature", r"\bEd25519(PrivateKey|\.GenerateKey)?\b|ssh-ed25519"),
    R("ecc-config", "ECDSA", "quantum", "medium", "signature", r"-----BEGIN EC PRIVATE KEY-----|\becdsa-sha2-nistp\d+\b|openssl\s+ecparam\b"),
    # DH / DSA
    R("dh", "DH", "quantum", "high", "key-agree", r"\bdh\.generate_parameters\b|\bDiffieHellman\b|createDiffieHellman\(|KeyAgreement\.getInstance\(\s*\"DH\"|ssl_dhparam|\bdhparam\b"),
    R("dsa", "DSA", "quantum", "high", "signature", r"\bdsa\.generate_private_key\b|KeyPairGenerator\.getInstance\(\s*\"DSA\"|\bssh-dss\b|\bDSA\.(generate|Create)\("),
    # weak today
    R("md5", "MD5", "weak", "medium", "hash", r"\bhashlib\.md5\b|createHash\(\s*['\"]md5|MessageDigest\.getInstance\(\s*\"MD5\"|\bmd5\.(New|Sum)\b|\bMD5\.Create\(|\bMD5CryptoServiceProvider\b"),
    R("sha1", "SHA-1", "weak", "medium", "hash", r"\bhashlib\.sha1\b|createHash\(\s*['\"]sha1|MessageDigest\.getInstance\(\s*\"SHA-?1\"|\bsha1\.(New|Sum)\b|\bSHA1\.Create\(|\bSHA1withRSA\b|\bhashes\.SHA1\(\)"),
    R("3des", "3DES", "weak", "high", "block-cipher", r"\bDES3\b|\bDES-CBC3\b|\bTripleDES\b|\bdes-ede3\b|\bDESede\b|\b3DES\b|\bdes\.NewTripleDESCipher\b"),
    R("des", "DES", "weak", "high", "block-cipher", r"Cipher\.getInstance\(\s*\"DES/|\bfrom\s+Crypto\.Cipher\s+import\s+DES\b(?!3)|\bdes\.NewCipher\b|createCipheriv\(\s*['\"]des-(?:cbc|ecb)"),
    R("rc4", "RC4", "weak", "high", "stream-cipher", r"\bARC4\b|\bRC4\b|\brc4\.NewCipher\b"),
    R("ecb", "ECB", "weak", "medium", "block-cipher", r"\bMODE_ECB\b|\bmodes\.ECB\(|/ECB/|aes-\d+-ecb"),
    # already migrated
    R("ml-kem", "ML-KEM", "ready", "low", "kem", r"\bX25519MLKEM768\b|\bSecP(?:256r1|384r1)MLKEM\d+\b|\bML[-_]?KEM(?:[-_]?(?:512|768|1024))?\b|\bmlkem(?:512|768|1024)?(?:x25519)?\b|\bsntrup761x25519\b"),
    R("ml-dsa", "ML-DSA", "ready", "low", "signature", r"\bML[-_]?DSA(?:[-_]?(?:44|65|87))?\b"),
    R("slh-dsa", "SLH-DSA", "ready", "low", "signature", r"\bSLH[-_]?DSA\b|\bSPHINCS(?:\+|PLUS)\b"),
]

# "HIGH:!RC4:!MD5" switches these off
SWITCHED_OFF = re.compile(r"(?<=[:\s'\"=,])!\w[\w+-]*")

SMALL_KEY = re.compile(r"(?:key_size|keysize|modulusLength|bits|KeySize|initialize)\s*[=:(]\s*(512|768|1024|1536)\b", re.I)

LANG_BY_EXT = {
    ".py": "python", ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".ts": "javascript", ".tsx": "javascript",
    ".jsx": "javascript", ".java": "java", ".kt": "java", ".go": "go", ".cs": "csharp",
}
TEXT_EXT = {".conf", ".cfg", ".ini", ".yaml", ".yml", ".toml", ".json", ".xml", ".properties", ".env", ".sh", ".tf", ".pub", ".txt", ".md"}
CERT_EXT = {".pem", ".crt", ".cer", ".der", ".key"}

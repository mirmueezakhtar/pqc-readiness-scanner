from __future__ import annotations

import fnmatch
import os
import socket
import ssl
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .hybrid import supports_hybrid
from .rules import CERT_EXT, LANG_BY_EXT, MIGRATION, RULES, SMALL_KEY, SWITCHED_OFF, TEXT_EXT

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".tox", "vendor", "target", ".idea"}
MAX_BYTES = 2_000_000


@dataclass
class Finding:
    rule: str
    algorithm: str
    risk: str
    severity: str
    primitive: str
    location: str
    line: int = 0
    snippet: str = ""
    detail: str = ""
    migration: str = ""
    key_size: int | None = None
    source: str = "code"   # code | config | certificate | tls

    def to_dict(self) -> dict:
        return {k: v for k, v in asdict(self).items() if v not in (None, "")}


@dataclass
class Report:
    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    errors: list[str] = field(default_factory=list)


def _comment_only(line: str) -> bool:
    s = line.strip()
    return s.startswith(("#", "//", "*", "/*", "--")) and "BEGIN" not in s


def scan_text(text: str, location: str, lang: str | None, source: str = "code") -> list[Finding]:
    out: list[Finding] = []
    for n, line in enumerate(text.splitlines(), 1):
        if len(line) > 2000 or _comment_only(line):
            continue
        original, line = line, SWITCHED_OFF.sub("", line) if source != "code" else line
        seen = set()
        for rule in RULES:
            if rule.languages and lang not in rule.languages:
                continue
            if rule.pattern.search(line) and rule.algorithm not in seen:
                seen.add(rule.algorithm)
                out.append(Finding(rule.id, rule.algorithm, rule.risk, rule.severity, rule.primitive, location, n,
                                   original.strip()[:160], migration=MIGRATION.get(rule.algorithm, ""), source=source))
        m = SMALL_KEY.search(line)
        if m:
            # key size on the same line as the algorithm, or on the line right after it
            near = seen | {f.algorithm for f in out if f.location == location and f.line == n - 1}
            alg = next((a for a in ("RSA", "DH", "DSA") if a in near), None)
            if alg:
                size = int(m.group(1))
                out.append(Finding("small-key", alg, "weak", "high", "pke", location, n, line.strip()[:160],
                                   f"{size}-bit key, below the 2048-bit minimum", MIGRATION[alg], size, source))
    return out


def scan_certificate(path: Path) -> list[Finding]:
    try:
        from cryptography import x509
    except ImportError:
        return [Finding("cert-unparsed", "unknown", "quantum", "low", "signature", str(path),
                        detail="install the 'certs' extra (pip install pqc-readiness-scanner[certs]) to read certificates",
                        source="certificate")]
    data = path.read_bytes()
    certs = []
    try:
        if b"-----BEGIN CERTIFICATE-----" in data:
            certs = x509.load_pem_x509_certificates(data)
        elif path.suffix in (".der", ".cer", ".crt") and not data.startswith(b"-----"):
            certs = [x509.load_der_x509_certificate(data)]
    except ValueError as e:
        return [Finding("cert-error", "unknown", "weak", "low", "signature", str(path), detail=f"could not parse: {e}", source="certificate")]
    if not certs:
        # private keys and other PEM blocks fall back to text rules
        return scan_text(data.decode("utf-8", "replace"), str(path), None, "certificate")
    return cert_findings(certs, str(path), "certificate")


def cert_findings(certs, location: str, source: str) -> list[Finding]:
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, rsa
    out = []
    for i, cert in enumerate(certs):
        key = cert.public_key()
        subject = cert.subject.rfc4514_string() or "(no subject)"
        if isinstance(key, rsa.RSAPublicKey):
            alg, size, prim = "RSA", key.key_size, "pke"
        elif isinstance(key, ec.EllipticCurvePublicKey):
            alg, size, prim = "ECDSA", key.curve.key_size, "signature"
        elif isinstance(key, ed25519.Ed25519PublicKey):
            alg, size, prim = "Ed25519", 256, "signature"
        elif isinstance(key, dsa.DSAPublicKey):
            alg, size, prim = "DSA", key.key_size, "signature"
        else:
            alg, size, prim = type(key).__name__, None, "signature"
        weak = alg in ("RSA", "DSA") and size and size < 2048
        detail = f"cert #{i + 1} {subject}, {alg}-{size}, expires {cert.not_valid_after_utc:%Y-%m-%d}"
        out.append(Finding("cert-key", alg, "weak" if weak else "quantum", "high" if weak else "medium", prim,
                           location, detail=detail, migration=MIGRATION.get(alg, ""), key_size=size, source=source))
        sig = (cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else "").lower()
        if sig in ("md5", "sha1"):
            alg_name = "MD5" if sig == "md5" else "SHA-1"
            out.append(Finding("cert-sig-hash", alg_name, "weak", "high", "hash", location,
                               detail=f"cert #{i + 1} signed with {alg_name}", migration=MIGRATION[alg_name], source=source))
    return out


def scan_path(root: str | Path, exclude: list[str] | None = None) -> Report:
    rep = Report()
    root = Path(root)
    files = [root] if root.is_file() else []
    if root.is_dir():
        for d, dirs, names in os.walk(root):
            dirs[:] = [x for x in dirs if x not in SKIP_DIRS]
            files += [Path(d) / n for n in names]
    for f in sorted(files):
        rel = str(f.relative_to(root)) if root.is_dir() else str(f)
        if exclude and any(fnmatch.fnmatch(rel, pat) for pat in exclude):
            continue
        ext = f.suffix.lower()
        try:
            if f.stat().st_size > MAX_BYTES:
                continue
            if ext in CERT_EXT:
                for found in scan_certificate(f):
                    found.location = rel
                    rep.findings.append(found)
            elif ext in LANG_BY_EXT or ext in TEXT_EXT or f.name in ("sshd_config", "ssh_config", "nginx.conf", "Dockerfile"):
                lang = LANG_BY_EXT.get(ext)
                text = f.read_text(encoding="utf-8", errors="replace")
                rep.findings += scan_text(text, rel, lang, "code" if lang else "config")
            else:
                continue
            rep.files_scanned += 1
        except OSError as e:
            rep.errors.append(f"{rel}: {e.strerror}")
    return rep


def scan_tls(host: str, port: int = 443, timeout: float = 8) -> list[Finding]:
    """Connects once and reports the negotiated protocol, cipher and certificate key."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE   # we inspect, we do not trust
    loc = f"{host}:{port}"
    with socket.create_connection((host, port), timeout=timeout) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as s:
            version = s.version() or ""
            cipher = s.cipher()[0] if s.cipher() else ""
            der = s.getpeercert(binary_form=True)
    out = []
    if version in ("TLSv1", "TLSv1.1", "SSLv3"):
        out.append(Finding("tls-version", version, "weak", "high", "protocol", loc, detail=f"server negotiated {version}",
                           migration="Disable TLS < 1.2, prefer TLS 1.3.", source="tls"))
    kex = "ECDH" if "ECDHE" in cipher or version == "TLSv1.3" else "RSA" if cipher.startswith(("AES", "DES")) else "DH" if "DHE" in cipher else ""
    hybrid = False
    if version == "TLSv1.3":
        try:
            hybrid = supports_hybrid(host, port, timeout)
        except OSError:
            pass
    if hybrid:
        out.append(Finding("tls-hybrid", "ML-KEM", "ready", "low", "kem", loc, detail="supports the hybrid key exchange X25519MLKEM768",
                           source="tls"))
    elif kex:
        out.append(Finding("tls-kex", kex, "quantum", "medium", "key-agree", loc,
                           detail=f"{version} {cipher}: no hybrid key exchange, traffic recorded today can be decrypted later",
                           migration="Enable hybrid X25519MLKEM768 (OpenSSL 3.5+, BoringSSL, recent nginx/Caddy).", source="tls"))
    for weak in ("RC4", "3DES", "DES-CBC", "MD5"):
        if weak in cipher:
            out.append(Finding("tls-cipher", weak, "weak", "high", "block-cipher", loc, detail=f"cipher {cipher}", source="tls"))
    if der:
        try:
            from cryptography import x509
            out += cert_findings([x509.load_der_x509_certificate(der)], loc, "tls")
        except ImportError:
            pass
    return out

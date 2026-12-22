# pqc-readiness-scanner

![tests](https://github.com/mirmueezakhtar/pqc-readiness-scanner/actions/workflows/tests.yml/badge.svg)

Finds cryptography in your code, configs, certificates and TLS servers that will not survive quantum computers (RSA, ECC, Diffie-Hellman) or is already weak today (MD5, SHA-1, DES, 3DES, RC4, ECB, keys under 2048 bits). It outputs a crypto inventory as a CycloneDX CBOM, SARIF for GitHub code scanning, or a readable list with a migration hint for each item.

NIST published the first post-quantum standards (ML-KEM, ML-DSA, SLH-DSA) in 2024, and agencies now ask organisations to know where they use quantum-vulnerable crypto. The first step is always the same: make a list. Doing that by grepping five languages by hand is slow and easy to get wrong.

## What it looks at

| Source | How |
|---|---|
| Python, JavaScript/TypeScript, Java/Kotlin, Go, C# | language-specific patterns for library calls (`rsa.generate_private_key`, `generateKeyPairSync("rsa")`, `KeyPairGenerator.getInstance("EC")`, `rsa.GenerateKey`, `RSA.Create()`, ...) |
| Configs (nginx, ssh, yaml, env, Terraform, ...) | cipher strings, `ssl_dhparam`, `ssh-rsa`, PEM headers |
| Certificates (`.pem`, `.crt`, `.cer`, `.der`) | public key type and size, signature hash, expiry |
| Live servers (`--tls host`) | TLS version, cipher, certificate, and if the server supports the hybrid key exchange X25519MLKEM768 |

Each finding is either **QUANTUM** (fine today, broken by Shor's algorithm later; plan a migration) or **WEAK NOW** (fix soon). ML-KEM, ML-DSA and SLH-DSA that are in use already are counted as **ready**.

## Install

```bash
pip install "pqc-readiness-scanner[certs] @ git+https://github.com/mirmueezakhtar/pqc-readiness-scanner"
```

The `certs` extra installs `cryptography` to read certificates. Without it, code and config scanning still works.

## Usage

```
$ pqc-readiness-scanner examples/sample-app --only weak
[HIGH  ] WEAK NOW  RSA      auth.py:8
           key_size=1024)
           1024-bit key, below the 2048-bit minimum
[HIGH  ] WEAK NOW  3DES     config/nginx.conf:5
           ssl_ciphers         ECDHE-RSA-AES128-GCM-SHA256:DES-CBC3-SHA:RC4-SHA;
[HIGH  ] WEAK NOW  RC4      config/nginx.conf:5
           ssl_ciphers         ECDHE-RSA-AES128-GCM-SHA256:DES-CBC3-SHA:RC4-SHA;
[HIGH  ] WEAK NOW  RSA      certs/legacy.pem
           cert #1 CN=legacy.internal.example, RSA-1024, expires 2028-01-01
[HIGH  ] WEAK NOW  3DES     payments.js:7
           const c = crypto.createCipheriv("des-ede3-cbc", secret, Buffer.alloc(8));
[MEDIUM] WEAK NOW  MD5      auth.py:14
           return hashlib.md5(pw.encode()).hexdigest()
[MEDIUM] WEAK NOW  SHA-1    payments.js:12
           return crypto.createHash("sha1").update(body).digest("hex");

7 findings in 7 files: 7 weak today, 0 quantum-vulnerable
by algorithm: RSA 2, 3DES 2, MD5 1, RC4 1, SHA-1 1
```

Without `--only`, the same folder gives 20 findings (13 quantum-vulnerable).

```bash
pqc-readiness-scanner src/ -f cbom -o cbom.json      # CycloneDX 1.6 crypto inventory
pqc-readiness-scanner src/ -f sarif -o pqc.sarif     # upload to GitHub code scanning
pqc-readiness-scanner --tls example.com --tls mail.example.com:993
pqc-readiness-scanner . --exclude "tests/*" --exit-code --fail-on high
```

| Option | Meaning |
|---|---|
| `-f text\|json\|sarif\|cbom` | output format |
| `-o FILE` | write to a file |
| `--tls HOST[:PORT]` | inspect a live TLS endpoint (repeatable) |
| `--exclude GLOB` | skip matching paths (repeatable) |
| `--only weak\|quantum\|ready` | filter by kind |
| `--exit-code` | exit 1 when a finding is at or above `--fail-on` (default medium) |

### The CBOM

Each algorithm (and key size) becomes one `cryptographic-asset` component, with every place it was found listed under `evidence.occurrences`:

```json
{
  "type": "cryptographic-asset",
  "bom-ref": "crypto/algorithm/rsa-1024",
  "name": "RSA-1024",
  "cryptoProperties": {
    "assetType": "algorithm",
    "algorithmProperties": { "primitive": "pke", "nistQuantumSecurityLevel": 0, "parameterSetIdentifier": "1024" }
  },
  "evidence": { "occurrences": [ { "location": "auth.py", "line": 8 }, { "location": "certs/legacy.pem" } ] }
}
```

## Migration hints

| Found | Move to |
|---|---|
| RSA / ECDH / DH key exchange | ML-KEM (FIPS 203); in TLS the hybrid group X25519MLKEM768 |
| RSA / ECDSA / DSA / Ed25519 signatures | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205), hybrid during the transition |
| MD5, SHA-1 | SHA-256 or SHA-3 |
| DES, 3DES, RC4, ECB | AES-GCM or ChaCha20-Poly1305 |

## How it works

Files are walked (skipping `.git`, `node_modules`, `venv`, build folders) and picked by extension. Each line is checked against a list of regex rules; most rules only apply to one language so a Go call name in a Python file is not reported. Comment-only lines are skipped. A key size under 2048 is flagged when it appears on the same line as an RSA/DH/DSA call or on the next line. Certificates are parsed with `cryptography`. TLS checks open one connection with verification turned off, because the goal is to inspect, not to trust.

Python can not tell which key exchange group was used. So `hybrid.py` builds one ClientHello by hand that offers only X25519MLKEM768 without a key. A server that supports it answers "please retry with this group", all others answer with an error. That is enough to know, and no post-quantum library is needed.

In cipher strings like `HIGH:!RC4:!MD5`, the parts with `!` are switched off and not reported.

## Compared to other tools

- **IBM sonar-cryptography** builds a CBOM with real data-flow analysis through SonarQube. Much more precise, but you need a SonarQube server and it covers Java and Python.
- **Semgrep / CodeQL crypto rules** are good for single languages in CI. This tool covers code, config, certificates and TLS in one pass with no setup, and produces a CBOM.

## Limitations

- Pattern based. It can miss crypto hidden behind wrappers or config values, and it can flag a call that is never run.
- It does not know which library version you use, so it cannot tell if a TLS library already offers hybrid PQC groups.
- `--tls` reports one connection, not every cipher the server accepts.
- `HIGH`, `DEFAULT` and other groups in cipher strings are not expanded.

## Development

```bash
pip install -e ".[dev]"
pytest
```

## License

MIT

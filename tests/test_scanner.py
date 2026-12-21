import json
from pathlib import Path

import pytest

from pqc_readiness_scanner import scan_path, scan_text
from pqc_readiness_scanner.cli import main
from pqc_readiness_scanner.output import cbom, sarif

APP = Path(__file__).parent.parent / "examples" / "sample-app"


def algs(findings):
    return sorted({f.algorithm for f in findings})


def test_python_rsa_ecc_md5():
    code = "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\nh = hashlib.md5(b'x')\ne = ec.generate_private_key(ec.SECP384R1())\n"
    assert algs(scan_text(code, "a.py", "python")) == ["ECDSA", "MD5", "RSA"]


def test_small_key_on_next_line():
    code = "k = rsa.generate_private_key(public_exponent=65537,\n    key_size=1024)\n"
    small = [f for f in scan_text(code, "a.py", "python") if f.rule == "small-key"]
    assert small and small[0].key_size == 1024 and small[0].risk == "weak"


def test_2048_is_not_small():
    code = "rsa.generate_private_key(public_exponent=65537, key_size=2048)"
    assert not [f for f in scan_text(code, "a.py", "python") if f.rule == "small-key"]


def test_language_specific_rules_do_not_leak():
    # Go-style call in a Python file should not trigger the Go rule
    assert not scan_text("x = rsa.GenerateKey(r, 2048)", "a.py", "python")


def test_comments_are_ignored():
    assert not scan_text("# we used hashlib.md5 here before\n// createHash('sha1')", "a.js", "javascript")


def test_variable_named_ecdh_is_not_a_finding():
    assert not scan_text("module.exports = { ecdh, other };", "a.js", "javascript")


@pytest.mark.parametrize("line,alg", [
    ('KeyPairGenerator.getInstance("RSA")', "RSA"),
    ('Cipher.getInstance("DESede/CBC/PKCS5Padding")', "3DES"),
    ('MessageDigest.getInstance("SHA-1")', "SHA-1"),
])
def test_java(line, alg):
    assert alg in algs(scan_text(line, "A.java", "java"))


def test_csharp_and_go():
    assert algs(scan_text("var r = RSA.Create(); var m = MD5.Create();", "a.cs", "csharp")) == ["MD5", "RSA"]
    assert algs(scan_text("k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)", "a.go", "go")) == ["ECDSA"]


def test_config_ciphers():
    found = algs(scan_text("ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:DES-CBC3-SHA:RC4-SHA;", "nginx.conf", None, "config"))
    assert {"3DES", "RC4", "ECDH"} <= set(found)


def test_sample_app_scan_and_certificate():
    rep = scan_path(APP)
    assert rep.files_scanned == 7
    cert = [f for f in rep.findings if f.source == "certificate"]
    assert cert and cert[0].algorithm == "RSA" and cert[0].key_size == 1024 and cert[0].risk == "weak"
    assert {"RSA", "ECDSA", "ECDH", "DH", "MD5", "SHA-1", "3DES", "RC4", "Ed25519"} <= set(algs(rep.findings))


def test_exclude():
    rep = scan_path(APP, exclude=["config/*", "certs/*"])
    assert all(not f.location.startswith(("config", "certs")) for f in rep.findings)


def test_cbom_is_cyclonedx_1_6():
    doc = json.loads(cbom(scan_path(APP), "sample"))
    assert doc["bomFormat"] == "CycloneDX" and doc["specVersion"] == "1.6"
    rsa1024 = [c for c in doc["components"] if c["name"] == "RSA-1024"]
    assert rsa1024 and rsa1024[0]["type"] == "cryptographic-asset"
    assert rsa1024[0]["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 0
    assert all(c["evidence"]["occurrences"] for c in doc["components"])


def test_sarif_shape():
    doc = json.loads(sarif(scan_path(APP)))
    run = doc["runs"][0]
    ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert run["results"] and all(r["ruleId"] in ids for r in run["results"])


def test_cli_exit_code_and_output(tmp_path, capsys):
    assert main([str(APP)]) == 0
    assert main([str(APP), "--exit-code"]) == 1
    assert main([str(APP), "--exit-code", "--only", "weak", "--exclude", "*"]) == 0
    out = tmp_path / "cbom.json"
    assert main([str(APP), "-f", "cbom", "-o", str(out)]) == 0
    assert json.loads(out.read_text())["components"]


def test_cli_missing_path(capsys):
    assert main(["/no/such/dir"]) == 2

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


def test_switched_off_ciphers_are_not_findings():
    from pqc_readiness_scanner.scanner import scan_text
    off = scan_text("ssl_ciphers HIGH:!aNULL:!MD5:!RC4:!3DES;", "nginx.conf", None, "config")
    assert off == []
    on = scan_text("ssl_ciphers RC4-SHA:!MD5;", "nginx.conf", None, "config")
    assert [f.algorithm for f in on] == ["RC4"] and "!MD5" in on[0].snippet


def test_post_quantum_is_counted_and_never_fails(tmp_path, capsys):
    from pqc_readiness_scanner.cli import main
    (tmp_path / "nginx.conf").write_text("ssl_ecdh_curve X25519MLKEM768;\n")
    (tmp_path / "a.py").write_text("key = mldsa.generate('ML-DSA-65')\n")
    assert main([str(tmp_path), "--exit-code", "--fail-on", "low"]) == 0
    out = capsys.readouterr().out
    assert "No quantum-vulnerable" in out and "ML-KEM 1" in out and "ML-DSA 1" in out


def _serve(answer):
    import socket
    import threading
    srv = socket.create_server(("127.0.0.1", 0))
    got = []

    def run():
        c, _ = srv.accept()
        with c:
            got.append(c.recv(4096))
            c.sendall(answer)
    threading.Thread(target=run, daemon=True).start()
    return srv.getsockname()[1], got


def _retry(group):
    from pqc_readiness_scanner.hybrid import RETRY, _ext, _vec
    ext = _ext(43, b"\x03\x04") + _ext(51, group.to_bytes(2, "big"))
    body = b"\x03\x03" + RETRY + _vec(b"s" * 32, 1) + b"\x13\x01\0" + _vec(ext, 2)
    return b"\x16\x03\x03" + _vec(b"\x02" + _vec(body, 3), 2)


def test_hybrid_probe():
    from pqc_readiness_scanner.hybrid import supports_hybrid
    port, got = _serve(_retry(0x11EC))
    assert supports_hybrid("127.0.0.1", port) is True
    assert got[0][:3] == b"\x16\x03\x01" and b"\x11\xec" in got[0]
    assert supports_hybrid("127.0.0.1", _serve(_retry(0x001D))[0]) is False
    assert supports_hybrid("127.0.0.1", _serve(b"\x15\x03\x03\0\x02\x02\x28")[0]) is False
    assert supports_hybrid("127.0.0.1", _serve(b"HTTP/1.1 400 Bad\r\n")[0]) is False

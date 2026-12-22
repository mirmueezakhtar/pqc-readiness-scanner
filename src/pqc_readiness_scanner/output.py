"""Text table, JSON, SARIF 2.1.0 and CycloneDX 1.6 CBOM."""

from __future__ import annotations

import json
import uuid
from collections import Counter
from datetime import datetime, timezone

from . import __version__
from .rules import RULES
from .scanner import Finding, Report

SARIF_LEVEL = {"high": "error", "medium": "warning", "low": "note"}


def text(rep: Report) -> str:
    ready = Counter(f.algorithm for f in rep.findings if f.risk == "ready")
    done = "already post-quantum: " + ", ".join(f"{a} {n}" for a, n in ready.most_common()) if ready else ""
    rep = Report([f for f in rep.findings if f.risk != "ready"], rep.files_scanned, rep.errors)
    if not rep.findings:
        return f"No quantum-vulnerable or weak crypto found in {rep.files_scanned} files." + (f"\n{done}" if done else "")
    lines = []
    for f in sorted(rep.findings, key=lambda f: ({"high": 0, "medium": 1, "low": 2}[f.severity], f.location, f.line)):
        where = f"{f.location}:{f.line}" if f.line else f.location
        tag = "WEAK NOW " if f.risk == "weak" else "QUANTUM  "
        lines.append(f"[{f.severity.upper():6}] {tag} {f.algorithm:8} {where}")
        if f.snippet:
            lines.append(f"           {f.snippet}")
        if f.detail:
            lines.append(f"           {f.detail}")
    c = Counter(f.algorithm for f in rep.findings)
    weak = sum(1 for f in rep.findings if f.risk == "weak")
    lines.append("")
    lines.append(f"{len(rep.findings)} findings in {rep.files_scanned} files: {weak} weak today, {len(rep.findings) - weak} quantum-vulnerable")
    lines.append("by algorithm: " + ", ".join(f"{a} {n}" for a, n in c.most_common()))
    if done:
        lines.append(done)
    return "\n".join(lines)


def to_json(rep: Report) -> str:
    return json.dumps({"files_scanned": rep.files_scanned, "findings": [f.to_dict() for f in rep.findings], "errors": rep.errors}, indent=2)


def sarif(rep: Report) -> str:
    rep = Report([f for f in rep.findings if f.risk != "ready"], rep.files_scanned, rep.errors)
    used = {f.rule for f in rep.findings}
    rules = [{"id": r.id, "name": r.algorithm, "shortDescription": {"text": f"{r.algorithm} usage ({r.risk})"},
              "help": {"text": f.migration if (f := next((x for x in rep.findings if x.rule == r.id), None)) else ""}}
             for r in RULES if r.id in used]
    extra = sorted(used - {r.id for r in RULES})
    rules += [{"id": e, "shortDescription": {"text": e}} for e in extra]
    results = []
    for f in rep.findings:
        loc = {"physicalLocation": {"artifactLocation": {"uri": f.location.replace("\\", "/")}}}
        if f.line:
            loc["physicalLocation"]["region"] = {"startLine": f.line}
        msg = f"{f.algorithm}: {'weak today' if f.risk == 'weak' else 'not quantum-safe'}. {f.detail or f.snippet}. {f.migration}".strip()
        results.append({"ruleId": f.rule, "level": SARIF_LEVEL[f.severity], "message": {"text": msg}, "locations": [loc]})
    doc = {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
           "runs": [{"tool": {"driver": {"name": "pqc-readiness-scanner", "version": __version__,
                                         "informationUri": "https://github.com/mirmueezakhtar/pqc-readiness-scanner", "rules": rules}},
                     "results": results}]}
    return json.dumps(doc, indent=2)


def _asset_props(f: Finding) -> dict:
    nist = {"RSA": 0, "ECDSA": 0, "ECDH": 0, "DH": 0, "DSA": 0, "Ed25519": 0, "X25519": 0, "MD5": 0, "SHA-1": 0,
            "DES": 0, "3DES": 0, "RC4": 0, "ECB": 0,
            "ML-KEM": 3, "ML-DSA": 3, "SLH-DSA": 1}
    algo = {"primitive": f.primitive if f.primitive != "protocol" else "other",
            "nistQuantumSecurityLevel": nist.get(f.algorithm, 0)}
    if f.key_size:
        algo["parameterSetIdentifier"] = str(f.key_size)
    return {"assetType": "algorithm", "algorithmProperties": algo}


def cbom(rep: Report, name: str = "scanned-project") -> str:
    """CycloneDX 1.6 cryptographic bill of materials. One component per algorithm,
    with every place it was seen as an occurrence."""
    groups: dict[tuple, list[Finding]] = {}
    for f in rep.findings:
        groups.setdefault((f.algorithm, f.key_size), []).append(f)
    components = []
    for (alg, size), items in sorted(groups.items(), key=lambda x: (x[0][0], x[0][1] or 0)):
        ref = f"crypto/algorithm/{alg.lower()}" + (f"-{size}" if size else "")
        components.append({
            "type": "cryptographic-asset", "bom-ref": ref, "name": alg + (f"-{size}" if size else ""),
            "cryptoProperties": _asset_props(items[0]),
            "evidence": {"occurrences": [{"location": i.location, **({"line": i.line} if i.line else {})} for i in items]},
            "properties": [{"name": "pqc:risk", "value": items[0].risk}, {"name": "pqc:migration", "value": items[0].migration}],
        })
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
           "metadata": {"timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "tools": {"components": [{"type": "application", "name": "pqc-readiness-scanner", "version": __version__}]},
                        "component": {"type": "application", "name": name}},
           "components": components}
    return json.dumps(doc, indent=2)

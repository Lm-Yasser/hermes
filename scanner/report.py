"""Restitution des résultats : console, JSON et Markdown."""
from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

from scanner.checks import ALL_CHECKS
from scanner.findings import Finding, Severity

_SEV_RANK = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
}


def _sorted(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (_SEV_RANK[f.severity], f.check_id))


def print_console(findings: list[Finding], target: str) -> None:
    total = len(ALL_CHECKS)
    print()
    print("=" * 68)
    print(f"  HERMES — rapport d'audit du cœur 5G   (cible : {target})")
    print("=" * 68)
    if not findings:
        print(f"  [OK] Aucune faille détectée sur {total} contrôles.")
        print("=" * 68)
        return

    print(f"  {len(findings)} faille(s) détectée(s) sur {total} contrôles :")
    print("-" * 68)
    for f in _sorted(findings):
        print(f"  [{f.severity.value:8}] {f.check_id}  {f.title}")
        print(f"             cible   : {f.target}")
        print(f"             constat : {f.detail}")
        print(f"             réf     : {f.spec_ref}")
        print(f"             fix     : {f.remediation}")
        print("-" * 68)


def _summary(findings: list[Finding], target: str) -> dict:
    counts = {s.value: 0 for s in Severity}
    for f in findings:
        counts[f.severity.value] += 1
    return {
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "target": target,
        "checks_run": len(ALL_CHECKS),
        "findings_total": len(findings),
        "by_severity": counts,
    }


def write_reports(findings: list[Finding], target: str, out_dir: str | Path) -> dict:
    """Écrit un rapport JSON + Markdown horodaté. Renvoie les chemins."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")

    payload = {
        "summary": _summary(findings, target),
        "findings": [f.to_dict() for f in _sorted(findings)],
    }
    json_path = out / f"hermes-report-{stamp}.json"
    json_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")

    md_path = out / f"hermes-report-{stamp}.md"
    md_path.write_text(_render_markdown(payload), encoding="utf-8")
    return {"json": str(json_path), "markdown": str(md_path)}


def _render_markdown(payload: dict) -> str:
    s = payload["summary"]
    lines = [
        "# Rapport d'audit HERMES — cœur 5G",
        "",
        f"- **Cible** : `{s['target']}`",
        f"- **Généré le** : {s['generated_at']}",
        f"- **Contrôles exécutés** : {s['checks_run']}",
        f"- **Failles détectées** : {s['findings_total']}",
        "",
        "| Sévérité | Nombre |",
        "|----------|--------|",
    ]
    for sev, n in s["by_severity"].items():
        lines.append(f"| {sev} | {n} |")
    lines += ["", "## Détail des failles", ""]
    if not payload["findings"]:
        lines.append("Aucune faille détectée.")
    for f in payload["findings"]:
        lines += [
            f"### {f['check_id']} — {f['title']} (`{f['severity']}`)",
            "",
            f"- **NF** : {f['target']}",
            f"- **Référence** : {f['spec_ref']}",
            f"- **Constat** : {f['detail']}",
            f"- **Remédiation** : {f['remediation']}",
            f"- **Preuve** : `{json.dumps(f['evidence'], ensure_ascii=False)}`",
            "",
        ]
    return "\n".join(lines)

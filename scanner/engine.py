"""Moteur : exécute les 11 contrôles contre une cible et collecte les findings."""
from __future__ import annotations

import sys

import httpx

from core.common.config import LabConfig
from scanner.checks import ALL_CHECKS
from scanner.checks.base import ScanContext
from scanner.findings import Finding


async def run_scan(config: LabConfig) -> list[Finding]:
    findings: list[Finding] = []
    async with httpx.AsyncClient(timeout=10.0) as client:
        ctx = ScanContext(config=config, client=client)
        for check in ALL_CHECKS:
            try:
                result = await check.run(ctx)
            except Exception as exc:  # un contrôle qui plante ne stoppe pas le scan
                print(f"[!] {check.id} a échoué : {exc}", file=sys.stderr)
                continue
            if result is not None:
                findings.append(result)
    return findings

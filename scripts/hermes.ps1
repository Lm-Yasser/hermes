# HERMES — lanceur Windows (natif, sans Docker).
#
#   .\scripts\hermes.ps1                 # lance le cœur 5G CONFORME (1er plan, Ctrl+C pour arrêter)
#   .\scripts\hermes.ps1 -Vulnerable     # lance le cœur VULNÉRABLE
#   .\scripts\hermes.ps1 -Scan           # scanne le cœur en marche (cible : conforme)
#   .\scripts\hermes.ps1 -Scan -Vulnerable   # scanne (cible : vulnérable)
#   .\scripts\hermes.ps1 -Test           # lance les scénarios d'audit (13/13)
#   .\scripts\hermes.ps1 -Stop           # arrête un cœur lancé en arrière-plan
#
# Astuce : ouvrez DEUX terminaux — l'un pour le cœur, l'autre pour le scan.

param(
    [switch]$Vulnerable,
    [switch]$Scan,
    [switch]$Test,
    [switch]$Stop
)

$Root = Split-Path $PSScriptRoot -Parent
$Py = Join-Path $Root ".venv\Scripts\python.exe"

if (-not (Test-Path $Py)) {
    Write-Host "Environnement Python introuvable. Créez-le d'abord :" -ForegroundColor Yellow
    Write-Host "    python -m venv .venv" -ForegroundColor Yellow
    Write-Host "    .\.venv\Scripts\python.exe -m pip install -r requirements.txt" -ForegroundColor Yellow
    exit 1
}

Push-Location $Root
try {
    if ($Stop) {
        Get-CimInstance Win32_Process -Filter "Name='python.exe'" |
            Where-Object { $_.CommandLine -like '*run_lab.py*' } |
            ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
        Write-Host "HERMES : cœur arrêté."
        return
    }

    if ($Test) {
        & $Py "tests/run_audit_scenarios.py"
        return
    }

    $cfg = if ($Vulnerable) { "configs/vulnerable.yaml" } else { "configs/secure.yaml" }

    if ($Scan) {
        & $Py "-m" "scanner" "--config" $cfg
        return
    }

    # Défaut : lancer le cœur 5G au premier plan.
    & $Py "scripts/run_lab.py" "--config" $cfg
}
finally {
    Pop-Location
}

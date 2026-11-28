# HERMES — audit de sécurité d'un cœur 5G (Service-Based Architecture)

> Un **mini cœur 5G** (les Network Functions qui se parlent en API REST/HTTP)
> **et le scanner de sécurité qui l'audite** contre la **3GPP TS 33.501**.
> Le cœur est configurable *conforme* ou *vulnérable*, contrôle par contrôle —
> le scanner doit trouver exactement les failles activées, et aucune de plus.

Projet portfolio orienté **télécom + sécurité réseau**. Tourne **nativement sur
Windows, sans Docker** (Python 3.11). Pendant que le proxy Zero Trust *AEGIS*
couvre la sécurité côté **entreprise**, HERMES couvre le **cœur réseau opérateur**.

*Développé en août 2026, publié sur GitHub en novembre 2026 : le code a été versionné au moment de la publication, d'où un historique git court.*

---

## Ce que ça démontre

- Architecture 5G **Service-Based** : NRF (annuaire + OAuth2), AMF, SMF, UDM, AUSF, SEPP.
- **Autorisation inter-fonctions par jeton OAuth2 (JWT)** : signature, scope, audience, expiration.
- **Confidentialité de l'identité de l'abonné** : chiffrement SUPI → **SUCI** (ECIES Profil A : X25519 + AES + HMAC).
- **Sécurité du roaming** : interface **N32** protégée par un **SEPP** (l'équivalent 5G des problèmes SS7).
- Un **scanner** qui exploite réellement 11 classes de failles et produit un rapport façon pentest.
- **13/13 scénarios** de bout en bout : cœur conforme = 0 alerte, chaque faille détectée sans faux positif.

---

## Architecture

```mermaid
flowchart TD
    UE([UE / abonné]) -->|SUCI| AMF
    subgraph Core["Cœur 5G (réseau domestique 208-93)"]
        NRF[["NRF<br/>annuaire + OAuth2"]]
        AMF["AMF<br/>:8010"]
        SMF["SMF<br/>:8020"]
        UDM["UDM<br/>:8030"]
        AUSF["AUSF<br/>:8040 (SIDF)"]
        AMF -. s'enregistre / découvre / jeton .-> NRF
        SMF -. s'enregistre .-> NRF
        UDM -. s'enregistre .-> NRF
        AUSF -. s'enregistre .-> NRF
        AMF -->|1. authentifier| AUSF
        AMF -->|données abonné| UDM
        AUSF -->|SUCI -> SUPI| AUSF
    end
    SEPP["SEPP<br/>:8050 / :8051"]
    Visited([Réseau visité 310-260]) -->|N32| SEPP --> UDM
    HERMES{{"HERMES<br/>scanner"}} -.attaque.-> NRF & AMF & UDM & AUSF & SMF
```

**Séquence d'enregistrement d'un abonné** (`POST /register-ue`) :

```mermaid
sequenceDiagram
    participant UE
    participant AMF
    participant NRF
    participant AUSF
    UE->>AMF: SUCI (identité chiffrée)
    AMF->>NRF: découverte « donne-moi un AUSF »
    NRF-->>AMF: adresse de l'AUSF
    AMF->>NRF: demande un jeton OAuth2 (aud=AUSF, scope=nausf-auth)
    NRF-->>AMF: JWT signé
    AMF->>AUSF: authentifier (Bearer JWT) + SUCI
    AUSF->>AUSF: déchiffre SUCI -> SUPI (clé privée domestique)
    AUSF-->>AMF: SUPI (interne au cœur)
    AMF-->>UE: REGISTERED + 5G-GUTI (jamais le SUPI)
```

---

## Les 11 contrôles

| ID | Faille auditée | NF | Sévérité | Référence |
|----|----------------|----|----------|-----------|
| H-01 | Enregistrement de NF non authentifié | NRF | CRITICAL | TS 33.501 §13 ; TS 29.510 |
| H-02 | Service accessible sans jeton OAuth2 | UDM | CRITICAL | TS 33.501 §13.4 |
| H-03 | Signature de jeton non vérifiée (`alg:none`) | UDM | CRITICAL | TS 33.501 §13.4.1 ; RFC 8725 |
| H-04 | Scope de jeton non contrôlé | UDM | HIGH | TS 33.501 §13.4.1.2 |
| H-05 | Expiration de jeton non contrôlée | UDM | HIGH | TS 33.501 §13.4.1 ; RFC 6749 |
| H-06 | Audience de jeton non contrôlée | SMF | HIGH | TS 33.501 §13.4.1 |
| H-07 | SBI non chiffré (pas de TLS) | UDM | HIGH | TS 33.501 §13.1 |
| H-08 | Fuite du SUPI dans une réponse | AMF | CRITICAL | TS 33.501 §6.12 & Annexe C |
| H-09 | Découverte NRF non autorisée | NRF | MEDIUM | TS 29.510 ; TS 33.501 §13 |
| H-10 | Roaming inter-PLMN sans SEPP (N32) | UDM | HIGH | TS 33.501 §13.2 |
| H-11 | Rejeu de SUCI accepté | AUSF | MEDIUM | TS 33.501 Annexe C |

> **Chaîne de dépendances (défense en profondeur).** H-02 (aucun jeton exigé) et
> H-03 (signature non vérifiée) sont des contrôles *amont* : les désactiver rend
> aussi contournables les contrôles de scope/expiration/audience. Le test le
> vérifie explicitement.

---

## Démarrage rapide (Windows, sans Docker)

```powershell
# 1. Environnement (une seule fois)
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Ensuite, **deux terminaux** :

```powershell
# Terminal 1 — lancer le cœur 5G
.\scripts\hermes.ps1                # version CONFORME
.\scripts\hermes.ps1 -Vulnerable    # version VULNÉRABLE
```

```powershell
# Terminal 2 — lancer le scanner
.\scripts\hermes.ps1 -Scan                 # audite le cœur conforme  -> 0 faille
.\scripts\hermes.ps1 -Scan -Vulnerable     # audite le cœur vulnérable -> 11 failles
```

Et pour tout valider d'un coup (démarre/scanne/arrête 13 cœurs automatiquement) :

```powershell
.\scripts\hermes.ps1 -Test
```

Les rapports (JSON + Markdown) sont écrits dans `reports/`.

---

## Rapport de conseil

Les constats techniques du scanner sont traduits en livrable de conseil :
[docs/rapport-conseil/HERMES-rapport-conseil.pdf](docs/rapport-conseil/HERMES-rapport-conseil.pdf) —
synthèse exécutive, registre des risques, matrice probabilité × impact, recommandations regroupées en
chantiers et feuille de route de remédiation.

---

## Statut vérifié

| Élément | État |
|---------|------|
| Cœur 5G (NRF, AMF, SMF, UDM, AUSF, SEPP) démarre nativement | ✅ vérifié |
| Enregistrement + découverte + jetons OAuth2 de bout en bout | ✅ vérifié |
| Chiffrement/déchiffrement SUCI (ECIES Profil A) | ✅ vérifié |
| Scanner : 11 contrôles | ✅ vérifié |
| Scénarios d'audit (conforme = 0, isolation, vulnérable = 11) | ✅ **13/13** |
| Schéma interactif d'architecture | ✅ `docs/hermes-architecture.html` |

---

## Structure du repo

```
hermes/
  core/                    # le cœur 5G (la CIBLE auditée)
    common/                # config, modèles 3GPP, JWT, SUCI, gardes de sécurité
    nrf/  amf/  smf/  udm/  ausf/  sepp/
  scanner/                 # HERMES (l'AUDITEUR)
    checks/                # un fichier par contrôle H-01..H-11
    engine.py  report.py  findings.py
  configs/
    secure.yaml            # cœur conforme TS 33.501
    vulnerable.yaml        # les 11 faiblesses activées
  scripts/
    hermes.ps1             # lanceur Windows
    run_lab.py             # démarre toutes les NF dans un seul processus
  tests/
    run_audit_scenarios.py # les 13 scénarios de bout en bout
  docs/
    hermes-architecture.html  # schéma interactif (composants + liaisons expliqués)
  reports/                 # rapports d'audit générés
```

---

## Notes de modélisation (assumées et documentées)

Ce lab privilégie la **clarté pédagogique** sur la complétude industrielle. Les
raccourcis assumés :

- **HTTP/1.1 au lieu de HTTP/2.** Le SBI réel de la 5G utilise HTTP/2 ; ici on
  reste en HTTP/1.1 (uvicorn) pour la fiabilité. Les contrats d'API (chemins,
  JSON, JWT) sont identiques.
- **TLS modélisé.** On ne monte pas de vraie chaîne de certificats en local :
  chaque NF publie sa posture de transport (`tls`/`cleartext`) sur `/health`,
  et H-07 la lit. L'authentification mutuelle des NF est modélisée par un
  en-tête « certificat » partagé (`X-NF-Cert`).
- **Émission de jetons ouverte.** Le NRF délivre des jetons à qui les demande :
  l'audit se concentre sur la validation **côté producteur** (le vrai point
  faible en pratique). Un `ttl` négatif est autorisé pour tester H-05.
- **SUCI simplifié.** On chiffre le SUPI entier (un vrai SUCI ne chiffre que le
  MSIN et laisse MCC/MNC en clair). La clé du réseau domestique est dérivée
  d'une graine fixe pour que lab et scanner partagent la même clé.

Ces choix sont listés ici pour rester honnête sur ce qui est réel vs modélisé —
comme le fait le projet AEGIS.

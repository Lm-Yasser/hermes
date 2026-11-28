# Rapport de conseil HERMES — fiche pour l'entretien

Ce fichier explique les choix du rapport. Objectif : pouvoir défendre chaque note et chaque recommandation
devant un recruteur audit IT / conseil. À relire et à reformuler avec tes mots.

## 1. Rapport technique vs rapport de conseil

| | Rapport technique (`reports/*.md`) | Rapport de conseil (ce livrable) |
|---|---|---|
| Lecteur | Ingénieur qui corrige | Direction, RSSI, comité des risques |
| Unité | Une faille (H-01…H-11) | Un **risque métier** |
| Question | « Qu'est-ce qui est cassé ? » | « Qu'est-ce que ça coûte, et par quoi commencer ? » |
| Contenu | Constat, preuve, référence 3GPP | Synthèse, matrice P×I, chantiers, feuille de route |

Phrase d'entretien : *« J'ai traduit les onze constats techniques de mon scanner en registre des risques,
puis en cinq chantiers priorisés, pour qu'un décideur sache par quoi commencer. »*

## 2. La matrice Probabilité × Impact

- **Probabilité** = facilité d'exploitation **et** exposition. Question à se poser : *qui peut atteindre la faille ?*
  - 5 : depuis l'extérieur du cœur (le terminal, la radio, un partenaire) → H-08 : le SUPI part vers le téléphone.
  - 4 : depuis le réseau interne du cœur, sans identifiant → H-01, H-02, H-03.
  - 3 : il faut déjà avoir quelque chose (un jeton volé, une NF compromise) → H-04, H-05, H-06.
- **Impact** = conséquence pour l'opérateur : fuite massive (5), donnée personnelle ou usurpation (4), un abonné/traçage (3), information technique (2).
- **Score = P × I** ; critique ≥ 15, élevé 10–14, moyen 5–9, faible < 5.

Question piège possible : *« Pourquoi multiplier et pas additionner ? »* → la multiplication fait qu'un
risque très probable mais sans impact reste bas (et inversement) ; il faut les deux pour être critique.

## 3. Les deux choix à savoir défendre

1. **H-10 relevé de HIGH à critique.** Le scanner juge la faille seule. En analyse de risque on ajoute
   l'exposition : l'interconnexion (N32) est ouverte par nature à des opérateurs tiers. Historique : les abus
   du protocole SS7 en 2G/3G (géolocalisation, interception de SMS) venaient précisément de l'interconnexion.
2. **Effet de masquage H-02.** Si aucun jeton n'est exigé, on ne peut pas tester si la signature, l'expiration,
   l'audience ou le scope sont vérifiés. C'est pour ça qu'HERMES a des scénarios « une seule faille à la fois ».
   En audit, on appelle ça une **dépendance entre contrôles** : un contrôle défaillant en amont rend les suivants
   non testables.

## 4. Pourquoi regrouper en chantiers

Cinq risques critiques ont **une seule cause racine** : le cœur fait confiance à la position réseau au lieu
d'authentifier. Un auditeur recommande de traiter la cause (TLS mutuel + OAuth2 obligatoire) plutôt que
onze correctifs isolés. C'est le même principe que le **Zero Trust** d'AEGIS — lien à faire en entretien.

## 5. Pourquoi cet ordre dans la feuille de route

- **0–30 jours** : ce qui est peu coûteux et très efficace (validation des jetons = un composant de code).
- **30–90 jours** : ce qui demande de l'infrastructure (PKI, certificats, SEPP).
- **90–180 jours** : rendre la conformité **durable** (scanner en intégration continue, rotation des clés,
  revue des droits). Un auditeur ne veut pas seulement un constat ponctuel, il veut un contrôle qui dure.

## 6. Ce qu'il faut dire honnêtement

- C'est un **exercice sur un cœur de laboratoire** que j'ai construit, pas une mission chez un opérateur.
- Les notes P et I sont une **appréciation argumentée** ; en mission réelle, on les valide avec le client.
- La réduction du risque est **prouvée par contre-test** : configuration conforme = 0 écart, 0 faux positif.

## 7. Mots-clés que ce livrable te permet d'utiliser

registre des risques · matrice de risques · cause racine · plan de remédiation · contre-test (retest) ·
dépendance entre contrôles · appétence au risque · synthèse exécutive · référentiel (3GPP TS 33.501)

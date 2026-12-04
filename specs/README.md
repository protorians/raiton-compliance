# @raiton/compliance — Programme de spécifications

**Statut** : Brouillon v1 — 2026-12-03  
**Paquet** : `@raiton/compliance`  
**Famille** : Trust, Crypto & Compliance  
**Vague** : Vague 2 — Trust  
**Priorité** : P1

## Vision

`@raiton/compliance` transforme les politiques de conformité en contrôles exécutables : classification des données, rétention, demandes DSR, politiques machine-lisibles, preuves horodatées, rapports auditeurs, frameworks GDPR/HIPAA/PCI-DSS/SOC2/ISO 27001/AI Act/PSD2 et résidence des données. Il consomme `@raiton/auth`, `@raiton/vault`, `@raiton/workflow` et les hooks des autres modules.

## Ce que le module n'est pas

- Un cabinet de conseil ou un certificateur : il outille les contrôles et les preuves, pas l'audit légal.
- Un coffre cryptographique : `@raiton/vault` fournit les clés, signatures et crypto-shredding.
- Un système de billetterie DSR : il fournit le parcours et les preuves, les tâches humaines passent par `@raiton/workflow`.
- Un moteur de décision juridique : les politiques sont déclarées et validées par l'organisation.
- Un substitut aux modules métier : il les instrumente et collecte leurs preuves.

## Capacités et spécifications

| Capacité | Ce qu'elle apporte | Dépend de | Statut |
|---|---|---|---|
| `data-classification` | Classification PII, sensible, secret, public et propagation aux modules. | — | Incluse dans 001 |
| `retention` | Politiques de rétention par domaine, tenant, finalité et base légale. | data-classification | Incluse dans 001 |
| `dsr` | Demandes d'accès, suppression, portabilité et opposition avec preuve. | retention | Incluse dans 001 |
| `policies` | Règles machine-lisibles, contrôles continus et tests de conformité. | data-classification | Incluse dans 001 |
| `evidence` | Preuves horodatées, signées et exportables pour auditeurs. | policies | Incluse dans 001 |
| `reports` | Rapports prêts pour auditeurs par framework, période et périmètre. | evidence | Incluse dans 001 |
| `frameworks` | GDPR, HIPAA, PCI-DSS, SOC2, ISO 27001, AI Act, PSD2/SEPA avec contrôles mappés. | policies | Incluse dans 001 |
| `data-residency` | Localisation, transferts, régions et restrictions par tenant. | data-classification | Incluse dans 001 |

## Séquencement interne

1. **001 — Socle** : installation, configuration, contrats, adaptateur, plugin, événements, diagnostic, CLI minimale.
2. **Capacités P1** : activables indépendamment dès que le socle est stable.
3. **Capacités P2/P3** : opérations avancées, hooks écosystème, optimisation et administration.
4. **Durcissement** : tests de sécurité, snapshots de contrats, documentation FR/EN et guides de migration.

## Specs

| Code | Spec | Priorité | Statut |
|---|---|---|---|
| 001 | [Socle @raiton/compliance](./001-compliance-foundation/spec.md) | P1 | Implémenté |
| 001-Q | [Checklist de qualité](./001-compliance-foundation/checklists/requirements.md) | — | Validée |

> Les specs par capacité seront découpées après validation du socle et de la clarification du périmètre. Le présent document sert de contrat de programme : aucune capacité listée ne doit être implémentée hors d'une spec validée.

## Dépendances écosystème

- **`@raiton/auth`** : identité, consentement, organisations et rôles.
- **`@raiton/vault`** : signature des preuves et crypto-shredding.
- **`@raiton/workflow`** : DSR, revues et tâches humaines.
- **`@raiton/notify`** : notifications de DSR et d'échéances.
- **`@raiton/studio`** : tableaux de bord de conformité et preuves.
- Tous les modules instrumentés : hooks de classification, rétention, DSR et preuves.

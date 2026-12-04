# @raiton/compliance — Conformité exécutable

> Classification, rétention, DSR, politiques, preuves, rapports, frameworks et résidence des données.

**Famille** : Trust, Crypto & Compliance  
**Vague** : Vague 2 — Trust  
**Priorité** : P1  
**Statut** : initialisé — socle `001` implémenté  
**Framework cible** : Raiton `6.20.0-beta.41`

## Rôle

`@raiton/compliance` transforme les politiques de conformité en contrôles exécutables : classification, rétention, demandes DSR, politiques machine-lisibles, preuves horodatées et signées, rapports auditeurs, frameworks versionnés et résidence des données. Le module orchestre les briques Raiton et les hooks des autres modules ; il ne réimplémente ni auth, ni crypto, ni queue, ni workflow.

## Capacités

| Capacité | Description | Dépend de |
|---|---|---|
| `data-classification` | Niveaux public, interne, PII, sensible et secret, finalité, base légale, masquage et propagation. | foundation |
| `retention` | Politiques par domaine, tenant, finalité et base légale, holds et preuves d'exécution. | data-classification |
| `dsr` | Accès, suppression, portabilité et opposition avec vérification d'identité et échéance. | retention |
| `policies` | Règles machine-lisibles et contrôles continus. | data-classification |
| `evidence` | Preuves signées, vérifiables, révocables et exportables. | policies |
| `reports` | Rapports par framework, période et périmètre. | evidence |
| `frameworks` | GDPR, HIPAA, PCI-DSS, SOC2, ISO 27001, AI Act, PSD2. | policies |
| `data-residency` | Régions, transferts et restrictions par tenant. | data-classification |

## Démarrage

```bash
bun install
bun run typecheck
bun test tests
bun source/bin/index.ts compliance init --preset local
bun source/bin/index.ts compliance doctor --json
```

## Surfaces

- REST et OpenAPI depuis les contrats schema-first.
- GraphQL optionnel délégué aux mêmes handlers.
- MCP : `compliance.scan`, `compliance.report`, `compliance.dsr`, `compliance.evidence`.
- CLI : `init`, `doctor`, `capabilities`, `scan`, `report`, `evidence`, `dsr`, `classify`, `retention`, `residency`, `generate`.
- Studio et agents depuis les contrats publics.

## Garanties

- Une conformité sans preuve vérifiable est un écart, jamais un succès.
- Aucun secret dans les logs, erreurs, événements, audits ou preuves.
- Refus explicite : capacité inconnue, dépendance manquante, adaptateur incomplet, identité non vérifiée, transfert sans base légale, preuve altérée.
- Isolation multi-tenant sans révélation d'existence.
- Preuves append-only et révocation conservée.

Voir [README.md](./README.md) pour l'API complète, [AGENTS.md](./AGENTS.md) pour les invariants, [docs/errors.fr.md](./docs/errors.fr.md) pour le catalogue d'erreurs, [docs/security.fr.md](./docs/security.fr.md) pour le modèle de menace et [docs/migration.fr.md](./docs/migration.fr.md) pour la politique de compatibilité.

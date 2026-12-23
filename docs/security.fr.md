# Sécurité — @raiton/compliance

[English](./security.md) | **Français**

## Modèle de menace

Le module traite des métadonnées de conformité, des preuves et des exports DSR. Il ne détient pas les clés cryptographiques de production et ne remplace ni un KMS, ni un HSM, ni `@raiton/vault`.

| Menace | Contrôle |
|---|---|
| Fuite de secret dans un log ou une preuve | Nettoyage récursif des contextes d'audit et payloads de preuve |
| Altération d'une preuve | Digest SHA-256 canonique + signature Ed25519 vérifiée |
| Clé de signature compromise | Révocation de la preuve, rapport refusé, nouvelle preuve exigée |
| Accès croisé entre tenants | Filtre systématique et refus identique sans révéler l'existence |
| Suppression silencieuse sous obligation légale | Hold actif, prolongation prouvée, jamais de suppression implicite |
| Transfert sans base légale | Refus explicite, tentative stockée avec preuve |
| Hook de module absent | Statut `incomplete`/`skipped`, écart visible, jamais de succès simulé |
| Adaptateur incomplet | Refus au démarrage avec les capacités manquantes nommées |

## Signature des preuves

- `LocalEvidenceSigner` est réservé au développement et aux tests.
- En production, fournissez un `EvidenceSigner` KMS/HSM via `setEvidenceSigner()` ou le plugin.
- La clé publique est stockée avec la signature locale pour permettre la vérification inter-processus ; une clé de production ne doit jamais être exposée.
- Une preuve stockée est append-only : seule sa révocation peut modifier son statut.

## Données personnelles

- Les exports DSR contiennent les données demandées : stockez-les dans un adaptateur chiffré et supprimez-les selon la politique de rétention.
- Les événements publics ne contiennent pas de PII inutile.
- Les preuves référencent des identifiants et des empreintes, pas des valeurs secrètes.

## Défense en profondeur

- Gardes HTTP et scopes MCP obligatoires ; un outil MCP ne contourne jamais l'autorisation HTTP.
- Limitation de débit MCP configurée sur le serveur.
- Isolation tenant résolue côté serveur.
- Validation de configuration et diagnostic avant mise en production.
- Tests de sécurité multi-tenant, de non-régression CLI et de contrats.

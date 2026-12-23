# Catalogue d'erreurs — @raiton/compliance

[English](./errors.md) | **Français**

Chaque erreur publique porte un code stable, un statut HTTP cohérent et une remédiation documentée. Un refus ne révèle jamais l'existence d'une ressource ou d'un tenant.

| Code | Statut | Message |
|---|---|---|
| `COMPLIANCE_CONFIG_INVALID` | 500 | La configuration de conformité est invalide. |
| `COMPLIANCE_CONTRACT_INCOMPATIBLE` | 500 | Le contrat du module est incompatible avec cette version du runtime. |
| `COMPLIANCE_CAPABILITY_UNKNOWN` | 500 | La capacité demandée est inconnue. |
| `COMPLIANCE_CAPABILITY_DEPENDENCY` | 500 | Une dépendance de capacité est manquante. |
| `COMPLIANCE_CAPABILITY_NOT_IMPLEMENTED` | 501 | Cette capacité n'est pas encore implémentée. |
| `COMPLIANCE_CAPABILITY_DISABLED` | 403 | Cette capacité est désactivée. |
| `COMPLIANCE_SECRET_MISSING` | 500 | Un secret requis est absent de l'environnement. |
| `COMPLIANCE_ADAPTER_MISSING` | 500 | Aucun adaptateur de persistance n'est configuré. |
| `COMPLIANCE_ADAPTER_INCOMPLETE` | 500 | L'adaptateur de persistance est incomplet. |
| `COMPLIANCE_TENANT_REQUIRED` | 403 | Un tenant est requis. |
| `COMPLIANCE_TENANT_FORBIDDEN` | 403 | Accès refusé. |
| `COMPLIANCE_PERMISSION_DENIED` | 403 | Permission refusée. |
| `COMPLIANCE_CLASSIFICATION_NOT_FOUND` | 404 | Classification introuvable. |
| `COMPLIANCE_CLASSIFICATION_INVALID` | 422 | La classification est invalide. |
| `COMPLIANCE_RETENTION_POLICY_NOT_FOUND` | 404 | Politique de rétention introuvable. |
| `COMPLIANCE_RETENTION_EXECUTION_NOT_FOUND` | 404 | Échéance de rétention introuvable. |
| `COMPLIANCE_RETENTION_HOLD_ACTIVE` | 409 | Une conservation légale est active. |
| `COMPLIANCE_RETENTION_DURATION_INVALID` | 422 | La durée de rétention est invalide. |
| `COMPLIANCE_DSR_NOT_FOUND` | 404 | Demande DSR introuvable. |
| `COMPLIANCE_DSR_TYPE_INVALID` | 422 | Le type de demande DSR est invalide. |
| `COMPLIANCE_DSR_IDENTITY_REQUIRED` | 403 | L'identité du demandeur doit être vérifiée. |
| `COMPLIANCE_DSR_ALREADY_COMPLETED` | 409 | Cette demande DSR est déjà clôturée. |
| `COMPLIANCE_DSR_INCOMPLETE` | 409 | La demande DSR est incomplète : un module ne fournit pas le hook requis. |
| `COMPLIANCE_DSR_OVERDUE` | 409 | Cette demande DSR est en retard. |
| `COMPLIANCE_DSR_EXPORT_NOT_FOUND` | 404 | Export DSR introuvable. |
| `COMPLIANCE_POLICY_NOT_FOUND` | 404 | Politique introuvable. |
| `COMPLIANCE_POLICY_INVALID` | 422 | La politique est invalide. |
| `COMPLIANCE_CONTROL_NOT_FOUND` | 404 | Contrôle introuvable. |
| `COMPLIANCE_CONTROL_FAILED` | 409 | Un contrôle de conformité a échoué. |
| `COMPLIANCE_EVIDENCE_NOT_FOUND` | 404 | Preuve introuvable. |
| `COMPLIANCE_EVIDENCE_INVALID` | 422 | La preuve est invalide : son intégrité ou sa signature ne peut pas être vérifiée. |
| `COMPLIANCE_EVIDENCE_REVOKED` | 410 | Cette preuve a été révoquée. |
| `COMPLIANCE_EVIDENCE_SIGNING_FAILED` | 500 | La signature de la preuve a échoué. |
| `COMPLIANCE_REPORT_NOT_FOUND` | 404 | Rapport introuvable. |
| `COMPLIANCE_REPORT_INVALID` | 422 | Le rapport est invalide ou a été altéré. |
| `COMPLIANCE_REPORT_REFUSED` | 409 | Le rapport est refusé car une preuve est manquante ou invalide. |
| `COMPLIANCE_FRAMEWORK_NOT_FOUND` | 404 | Framework introuvable. |
| `COMPLIANCE_FRAMEWORK_DISABLED` | 403 | Ce framework est désactivé. |
| `COMPLIANCE_FRAMEWORK_VERSION_MISMATCH` | 409 | La version du framework ne correspond pas au mapping demandé. |
| `COMPLIANCE_RESIDENCY_RULE_NOT_FOUND` | 404 | Règle de résidence introuvable. |
| `COMPLIANCE_RESIDENCY_TRANSFER_DENIED` | 403 | Le transfert de données est interdit par la politique de résidence. |
| `COMPLIANCE_RESIDENCY_BASIS_REQUIRED` | 422 | Une base légale est requise pour ce transfert. |
| `COMPLIANCE_RESIDENCY_LOCATION_NOT_FOUND` | 404 | Localisation de données introuvable. |
| `COMPLIANCE_BUDGET_EXCEEDED` | 429 | Le quota ou le budget est dépassé. |

## COMPLIANCE_CONFIG_INVALID

Configuration absente, valeur hors bornes, capacité inconnue, dépendance non résolue ou adaptateur incomplet. Corrigez `raiton-compliance.config.json`, puis exécutez `raiton compliance doctor --json`.

## COMPLIANCE_CAPABILITY_DISABLED

La capacité est déclarée mais désactivée dans `capabilities`. Aucune route, table, commande, outil MCP ou consommateur de cette capacité n'est monté. Activez-la explicitement ou retirez l'appel.

## COMPLIANCE_CLASSIFICATION_INVALID

Niveau inconnu, finalité absente, base légale absente ou durée hors bornes. Déclarez une finalité et une base légale vérifiables ; le module refuse de fonctionner en mode permissif.

## COMPLIANCE_RETENTION_HOLD_ACTIVE

Une conservation légale ou contentieuse est active. L'échéance est prolongée avec la base légale et une preuve `retention.extended`, jamais supprimée silencieusement.

## COMPLIANCE_DSR_IDENTITY_REQUIRED

La demande existe mais l'identité du demandeur n'a pas été vérifiée. Appelez `verifyIdentity` avec une méthode et un acteur avant tout accès, export ou suppression.

## COMPLIANCE_DSR_INCOMPLETE

Un module instrumenté ne fournit pas le hook `collect`, `erase` ou `object` requis. La demande est marquée incomplète, jamais terminée. Ajoutez le hook puis relancez le traitement ou rejetez la demande avec un motif.

## COMPLIANCE_DSR_OVERDUE

L'échéance DSR est dépassée. Le diagnostic et le scan nomment la demande, l'échéance et le responsable. Assignez un responsable et traitez la demande.

## COMPLIANCE_EVIDENCE_INVALID

L'empreinte ou la signature ne correspond plus au contenu. La preuve est refusée et tout rapport qui la référence est refusé. Vérifiez la clé de signature ; ne modifiez jamais une preuve stockée.

## COMPLIANCE_EVIDENCE_REVOKED

La preuve a été révoquée (clé compromise, erreur de contrôle). Elle reste consultable avec son motif et son empreinte d'origine, mais elle n'est plus valide.

## COMPLIANCE_REPORT_REFUSED

Une preuve est manquante ou invalide pour la période et le périmètre. Le rapport est marqué `refused` avec ses écarts ; corrigez les contrôles puis régénérez-le.

## COMPLIANCE_RESIDENCY_TRANSFER_DENIED

La région cible est interdite ou n'est pas autorisée par la règle de résidence. Le transfert est enregistré avec `approved: false` et une preuve, puis bloqué.

## COMPLIANCE_RESIDENCY_BASIS_REQUIRED

La région cible sort du périmètre autorisé et aucune base légale n'est fournie. Renseignez `legalBasis` ou déclarez une base de transfert dans la règle.

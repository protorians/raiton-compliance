# Guide de migration — @raiton/compliance

[English](./migration.md) | **Français**

**Version de contrat actuelle** : `1.0.0`  
**Version de configuration** : `1`

## Politique de compatibilité

- Toute rupture de contrat d'adaptateur, de configuration, d'événement, de route publique ou de sortie de contrôle est **majeure**.
- Les ajouts de champs optionnels, de capacités ou de handlers sont **mineurs**.
- Les corrections de message, de documentation ou de comportement non contractuel sont **patch**.
- Une version majeure fournit un guide de migration et, lorsque possible, un codemod.

## Migrer la configuration

1. Lisez `configVersion` dans `raiton-compliance.config.json`.
2. Comparez avec `CONFIG_VERSION` exporté par le module.
3. Si la version diffère, le démarrage échoue avec `COMPLIANCE_CONTRACT_INCOMPATIBLE` : appliquez ce guide avant de démarrer.
4. Validez avec `raiton compliance doctor --json`.

## Migrer un adaptateur

Le contrat `ComplianceAdapter` est versionné par le paquet. Pour une montée majeure :

1. Régénérez le squelette avec `raiton compliance generate --orm <orm> --dialect <dialect>`.
2. Comparez les méthodes ajoutées ou modifiées ; les preuves existantes ne doivent jamais être réécrites.
3. Implémentez les nouvelles méthodes en conservant l'isolation tenant et l'append-only des preuves.
4. Faites passer les tests de contrat et de non-régression.

## Migrer les événements

- Le champ `version` de chaque `defineEvent` est incrémenté en cas de rupture.
- Conservez les consommateurs sur l'ancienne version pendant la transition ; publiez les deux versions si nécessaire.
- Les payloads ne contiennent jamais de secret ; ne réintroduisez pas de données personnelles inutiles lors d'un changement.

## Migrer un framework

Un mapping versionné peut ajouter, retirer ou modifier des contrôles. Un rapport généré avec une ancienne version reste vérifiable : `reports.verify()` retourne `changes` avec les contrôles ajoutés, retirés et modifiés. Régénérez le rapport pour la nouvelle version avant un audit.

## Migrer les routes et la CLI

- Les routes publiques sont listées dans `COMPLIANCE_HTTP_CONTRACTS` et les commandes dans l'aide `raiton compliance --help`.
- Une route retirée est majeure ; une route ajoutée est mineure.
- Les codes de sortie CLI documentés restent stables : `0` succès, `1` refus métier, `2` erreur de diagnostic ou de configuration.

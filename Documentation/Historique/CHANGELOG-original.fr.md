# Changelog

Toutes les modifications notables du dépôt `GSEVS-GalacticShrine-Securite` doivent être documentées dans ce fichier.

Format inspiré de [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/).
Ce projet utilise une logique de versionnement alignée sur les versions d'assembly du projet `.csproj`.

---

## [1.0.0.17] - 2026-07-12

### Modifié

- Simplification et normalisation des clés de traduction selon une convention courte et explicite en `PascalCase`.
- Suppression des préfixes et formulations redondants tels que `MessageException`, les articles grammaticaux et le suffixe `AvecVars`.
- Mise à jour des ressources de toutes les cultures, des classes `Resources.Designer.cs` et de toutes les références C#.


## [1.0.0.16] - 2026-07-12

### Corrigé

- Révision des traductions de toutes les cultures prises en charge.
- Normalisation de la ponctuation et conservation des paramètres de format.
- Correction des contresens, artefacts de traduction et termes techniques protégés.
- Déclaration explicite du français comme langue neutre de l’assembly.

## [1.0.0.15] - 2026-07-12

### Modifié

- Utilisation de la ressource localisée `TailleDeCleInvalide` dans les providers AES à clé API.
- Utilisation de la ressource localisée `AlgorithmeHachageNonImplemente` dans le calculateur de hachage.

## [1.0.0.13] - 2026-07-04

### Résumé

Cette version extrait les fonctionnalités de sécurité dans une DLL dédiée : cryptage, providers AES, hachage et contrats associés.

### Dépôt

- Projet `GalacticShrine.Securite` : dépôt `GSEVS-GalacticShrine-Securite`.
- Modèle cible : une DLL = un dépôt GitHub dédié.

### Dépendances projet

- `GalacticShrine`

### Ajouté

- Ajout du contrat `ICryptage`.
- Ajout du registre de cryptage.
- Ajout des providers AES pour mot de passe, clé API et combinaison.
- Ajout des modes AES CBC, CCM, CFB et GCM selon les providers.
- Ajout du calculateur de hachage.
- Ajout des énumérations de type de cryptage, mode de cryptage et hachage.

### Notes

- Première entrée de changelog créée à partir de l’état réel de l’archive récente.
- Les changements antérieurs éventuels ne sont pas détaillés dans ce dépôt.

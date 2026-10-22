# olik-security-kit — AGENTS.md

> Contrat court pour Claude Code, Codex, Kiro. Langue : français avec accents. Détails : [README.md](README.md).

## Purpose
Audit de sécurité automatisé pour projets Symfony + Next.js : scan de secrets, vérification des en-têtes HTTP, SAST (PHP + TypeScript), hook pre-commit, workflow CI réutilisable.

## Stack et lancement
Node (CLI `olik-security`, `bin/audit.js`). `npm test` (`node --test`) · `npm run audit:secrets|audit:headers|audit:vuln|audit:all`. Patterns : `config/patterns.js` (secrets) et `config/frameworks.js` (SAST). Hook : `hooks/pre-commit.sh`.

## Garde-fous
1. Les patterns et rapports ne doivent jamais contenir de vrai secret : fixtures factices uniquement.
2. Ajouter un pattern = ajouter un test (`test/`) qui le détecte et un test qui évite le faux positif courant.
3. Un scan de site ou de dépôt tiers exige l'accord d'Olivier (cible, périmètre) ; `headers <url>` se limite à des requêtes de lecture.
4. Le workflow `.github/workflows/audit.yml` est consommé par d'autres dépôts via `@main` : changer son interface peut casser leur CI, vérifier avant de pousser.
5. Ne pas pousser sur `main` sans accord d'Olivier.

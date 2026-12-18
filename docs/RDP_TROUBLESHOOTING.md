# Dépannage RDP et blocages Windows

## Diagnostic rapide

```bash
airdp doctor --deep
airdp doctor --deep --json
airdp bundle --output ~/.airdp/bundles/diag.zip
```

## Blocages Edge / IE / Server Manager

AirDP nettoie automatiquement les processus suivants avant/après le bootstrap :
`msedge.exe`, `MicrosoftEdge.exe`, `msedgewebview2.exe`, `iexplore.exe`, `ServerManager.exe`.

Le nettoyage post-connexion via l'agent :
- arrête ces processus ;
- supprime les entrées de démarrage automatique Edge dans le registre ;
- supprime les raccourcis Edge du dossier Startup.

Commandes utiles :

```bash
airdp up 'user@host'
airdp bootstrap --force
airdp clean --all
```

Si un écran de première connexion Windows ou une popup modale bloque le bootstrap :
- `airdp setup` tente automatiquement la fermeture des popups et la saisie des identifiants Windows ;
- vérifier `~/.airdp/sessions/<cible>/logs/rdp_screen.png` ;
- relancer `airdp reconnect`.

## Watchdog et reconnexion

- Un watchdog est lancé avec la session (`~/.airdp/sessions/<cible>/watchdog.pid`) et relance l'agent s'il tombe.
- `airdp reconnect [cible]` relance la session RDP, restaure le `cwd` précédent et relance l'agent.

## Vérifications utiles

```bash
airdp status --json
airdp tools --verify
airdp metrics
airdp journal export html --output journal.html
```

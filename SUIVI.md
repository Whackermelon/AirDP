# AirDP - Suivi du projet

Dernière mise à jour : **17 décembre 2026**  
Périmètre : suivi des éléments ajoutés/modifiés, décisions techniques, validations et backlog des évolutions à venir.

## 1. Vue d'ensemble

AirDP est un outil d'administration/audit RDP pour environnements autorisés (labs AD, examen, missions). Il combine :

- un client Python côté Linux (`airdp_lib/`) ;
- une session RDP xfreerdp avec partage `\\tsclient\airdp` ;
- un agent Go résident côté Windows (`relay/agentd`) avec TLS pin, reconnexion, workers PowerShell/natif et transferts ;
- un gateway local multi-cibles avec TLS, tokens rotatifs et ports persistants ;
- des playbooks AD/CTF (winPEAS, SharpHound, PowerView/PowerUp, NetExec) ;
- un coffre chiffré de credentials/playbooks et un journal auditable.

Cette archive est une exportation propre du projet : elle contient le code, les scripts, les tests et les binaires de `tools/`, mais **pas** l'état d'exécution local (`~/.airdp`), les sessions, le coffre, les journaux, les credentials ou les données VPN.

## 2. Journal des modifications et ajouts

### 2.1 Protocole, agent et transport

- Ajout de `airdp_lib/proto.py` : framing binaire length-prefixed (`FRAME_JSON=1`, `FRAME_DATA=2`), lecteur de trames `FrameReader`, keepalive TCP.
- Refonte de `airdp_lib/agent.py` :
  - connexion persistante `_ClientConn` multiplexée ;
  - `request(stream_cb, timeout)` avec streaming et annulation ;
  - `alive()` vérifie l'état réel de l'agent via le gateway ;
  - méthodes `exec`, `exec_parallel`, `exec_native`, `exec_auto`, `ping`, presse-papiers, etc.
- Ajout de `airdp_lib/tunnel.py` : tunnels TCP/FS binaires, fenêtre/flow-control avec acks (4 Mo), `fs_stat`, `fs_list`.
- Ajout de `airdp_lib/gateway.py` : daemon gateway multi-cibles (`_gateway`) :
  - port API local + port agent, TLS par défaut ;
  - certificat/clé persistants (`gateway_cert.pem`, `gateway_key.pem`) ;
  - ports persistants (`gateway.last.json`) ;
  - tokens persistants (`gateway_tokens.json`), historique jusqu'à 200 tokens ;
  - rotation périodique `AIRDP_TOKEN_ROTATE_SECS` (défaut 300 s) ;
  - relay RDP par cible ;
  - désenregistrement et arrêt automatique quand plus aucune cible n'est active.
- Refonte de `airdp_lib/broker.py` : client gateway, `target_status`, gestion des ports/TLS ; ancienne classe `Broker` conservée pour compatibilité.
- Ajout de l'agent Go `relay/agentd/main.go` :
  - TLS pin, token, reconnexion automatique ;
  - transport direct TCP + fallback relais RDP ;
  - gestion des workers PowerShell et natif ;
  - pool de workers parallèles (`parallel_workers=3`) ;
  - routage `engine` (`auto`, `native`, `powershell`) ;
  - ping direct côté agent ;
  - tunnels TCP/FS, compression zlib, SHA-256 streaming ;
  - fenêtre d'ack 4 Mo ;
  - `fs_open`/`fs_read`/`fs_write`/`fs_stat`/`fs_list` ;
  - correction du rechargement de config (`cfgPath` initialisé avec le bon chemin, fallback défaut) ;
  - conservation de l'état des workers à la déconnexion/reconnexion.
- Ajout du worker natif Go `relay/nativeworker/` (`main.go`, `proc_windows.go`, `proc_unix.go`) :
  - exécution via `cmd.exe /Q /D /S /C` avec `SysProcAttr.CmdLine` et `HideWindow` ;
  - streaming, `cd`, annulation par `taskkill /T /F`.
- Ajout de `go.mod` (`module airdp`, `go 1.20`).

### 2.2 Transferts, tunnels et pivot

- Refonte de `airdp_lib/transfer.py` :
  - `agent_push_file` / `agent_pull_file` avec 3 retries ;
  - reprise via fichier `.airdp.part` ;
  - vérification SHA-256 locale/distante ;
  - compression zlib adaptative ;
  - fenêtre/acks et barre de progression ;
  - fallbacks HTTP/SMB/RDP conservés.
- Ajout dans `airdp_lib/extras.py` :
  - port forwarding via tunnels agent (`airdp _portfwd`) ;
  - SOCKS5 (`airdp _socksd`) ;
  - journal chiffré AES-GCM ;
  - diagnostic `doctor` ;
  - mise à jour/reconstruction des modules.

### 2.3 RDP, staging et nettoyage

- Modifications dans `airdp_lib/rdp.py` :
  - staging gz + SHA-256 pour `airdp-agentd.exe` et `airdp-native.exe` ;
  - `_copy_if_changed` pour éviter les copies inutiles ;
  - attente de session accélérée ;
  - bootstrap via Échap + Win+R ;
  - évitement du presse-papiers si `clipd` tourne ;
  - arrêt propre de la session et de Xvfb.
- Remplacement de `tools/InvisiShellProfiler.dll` par la DLL fonctionnelle du cours (`InShellProf.dll`, 117 248 octets) car l'ancienne version ne bypassait pas AMSI.
- Ajout/modification de `windows/airdp-launch.ps1` :
  - vérification SHA-256 et décompression gz des binaires ;
  - préférence pour `C:\AD\Tools\InviShell\InShellProf.dll` si présent, sinon DLL stagée ;
  - configuration du profiler CLR (`COR_ENABLE_PROFILING`, `COR_PROFILER`, `COR_PROFILER_PATH`) ;
  - arrêt des anciens `airdp-agentd`/`airdp-native` et suppression du lock avant lancement.
- Ajout de `windows/airdp-psworker.ps1` :
  - streaming direct via `Console.Out` et verrou partagé ;
  - entrée `BlockingCollection` ;
  - plus de fichier temporaire pour les commandes ;
  - chargement en mémoire des modules `.ps1.gz` (PowerView/PowerUp) ;
  - nettoyage des fichiers temporaires.
- Ajout de `windows/airdp-bootstrap.cmd`.

### 2.4 Console interactive, coffre, NetExec et playbooks

- Refonte de `airdp_lib/interactive.py` :
  - contexte credentials actif ;
  - commandes `creds`, `playbook`, `journal`, `opsec`, `config`, `tickets`, `secrets`, `ad`, `nxc`, `smb`, `ldap`, `winrm` ;
  - complétion distante via `fs_list` ;
  - commandes `cmd|native`, `par|parallel` ;
  - reprise sans prompt d'une session active ;
  - auto-bootstrap agent si nécessaire ;
  - nettoyage RDP sur `exit`/`quit`/EOF/Ctrl+C (`_cleanup_target_session`).
- Ajout de `airdp_lib/vault.py` :
  - coffre credentials/profils/playbooks chiffré ;
  - merge des credentials découverts ;
  - credentials actifs (`set_active_cred`/`get_active_cred`) ;
  - chiffrement AES-GCM des journaux (`encrypt_blob`/`decrypt_blob`).
- Ajout de `airdp_lib/nxc.py` : parsing NetExec SMB/LDAP/WinRM, credentials/hashes/secrets, résumé et suggestions de playbooks.
- Modifications de `airdp_lib/cli.py` :
  - sous-commandes principales (`up`, `connect`, `shell`, `exec`, `push`, `pull`, `pivot`, `status`, `down`, `sessions`, `interactive`, `doctor`, `tools`) ;
  - commandes internes `_gateway`, `_broker`, `_portfwd`, `_socksd`, `_keepalive` ;
  - fermeture RDP propre sur `connect`/`shell`.
- Modifications de `airdp_lib/playbook.py` :
  - winPEAS/SharpHound ;
  - fallback AV/EDR automatique ;
  - fallback examen **PowerUp `Invoke-AllChecks` en mémoire** via modules gzip ;
  - fonction `_run_powerup` améliorée : vérifie `Invoke-AllChecks`, recharge PowerView/PowerUp depuis `.ps1.gz` si absent, streame et sauvegarde le loot ;
  - `AIRDP_NO_EXEMPT=1` pour ignorer le dossier exempté et tester le parcours examen ;
  - chemin prioritaire : exemption lab si disponible, sinon PowerUp en mémoire sans upload de winPEAS détecté ;
  - arguments winPEAS ignorés avec message clair lors du fallback PowerUp ;
  - `_run_seatbelt_mem` / `_run_seatbelt` conservés mais Seatbelt du cours reste inutilisable (groupes invalides).

### 2.5 Outils, loaders et fichiers ajoutés

- Ajouts dans `tools/` (binaires précompilés) :
  - `airdp-agentd.exe`, `airdp-agentd.exe.gz`, `airdp-agentd.exe.sha256` ;
  - `airdp-native.exe`, `airdp-native.exe.gz`, `airdp-native.exe.sha256` ;
  - `airdp-relay.exe` ;
  - `agent.exe` (ligolo-ng agent Windows) ;
  - `InvisiShellProfiler.dll` (version fonctionnelle) ;
  - `modules/PowerView.ps1`, `modules/PowerView.ps1.gz` ;
  - `modules/PowerUp.ps1`, `modules/PowerUp.ps1.gz` ;
  - `winpeas.exe`, `sharphound.zip` ;
  - `Loader.exe`, `NetLoader.exe`, `Seatbelt.exe` (outils cours/lab) ;
  - `airdp-loader-native.exe`, `airdp-loader.exe`, `airdp-helper.dll` (loaders expérimentaux).
- Sources ajoutées :
  - `tools/loader_c/loader.c` : loader C natif (host CLR `CorBindToRuntimeEx`, patch AMSI/ETW) ;
  - `tools/helper_src/Helper.cs` + `.csproj` : helper .NET Framework 4.8 de chargement XOR/Assembly.Load ;
  - `tools/loader_src/Program.cs` + `.csproj` : loader C# net48 expérimental.
- Correction du helper .NET :
  - ajout de garde-clé et de logs de debug ;
  - support optionnel `AIRDP_HOLD_MS` ;
  - reconstruction du binaire `tools/airdp-helper.dll` (correction du `DivideByZeroException` observé avec l'ancien binaire).
- Documentation ajoutée :
  - `README.md` (installation, usage, architecture, variables, fallback examen, reconstruction, tests) ;
  - `SUIVI.md` (ce fichier).

### 2.6 Tests et validation

- Ajout de `tests/test_airdp.py` : 14 tests couvrant :
  - transport RDP fallback ;
  - staging gz + intégrité SHA ;
  - stream agent TCP + annulation ;
  - tunnels/transferts/SOCKS/port-forward ;
  - état worker après reconnexion ;
  - complétion distante ;
  - gateway multi-cibles + rotation token ;
  - `quit`/Ctrl+C ferment RDP ;
  - reprise session active sans prompt ;
  - parsing NetExec/vault/playbooks ;
  - transfert HTTP Range/reprise ;
  - relais RDP ;
  - vault roundtrip ;
  - wrapper sans double `-WindowStyle`.
- Validation : suite **14/14 OK**.
- Tests live VM lab :
  - agent Go connecté, `whoami`, commandes PowerShell/natives, `fs_list` ;
  - transfert push/pull ;
  - fallback winPEAS via `C:\AD\Tools` exempté ;
  - modules PowerView/PowerUp gzip en mémoire et `Invoke-AllChecks` ;
  - test examen simulé `AIRDP_NO_EXEMPT=1` : `run_peas` rc=0 en **13,6 s**, sortie PowerUp streameé, loot sauvegardé, aucune nouvelle alerte Defender `AMSI_Patch_T` ;
  - test explicite du rechargement PowerUp en mémoire après suppression de la fonction : `LOADED`.

## 3. État AV/EDR et décisions techniques

### 3.1 Décision par défaut pour l'examen

Le chemin par défaut de `airdp peas` sans dossier exempté est **PowerUp/PowerView en mémoire** :

- modules PowerShell stockés en `.ps1.gz` ;
- décompression et `ScriptBlock::Create` en mémoire dans le worker PowerShell ;
- aucun binaire winPEAS détecté écrit sur disque cible ;
- aucun patch AMSI/ETW comportemental ;
- sortie streamée et sauvegardée dans `~/.airdp/loot/`.

### 3.2 Constats sur les loaders AMSI/ETW

- `tools/airdp-loader-native.exe` + `tools/airdp-helper.dll` chargent correctement un payload `.NET` XOR en mémoire après correction du helper (test `--help` et `userinfo`).
- Cependant, Defender déclenche `Behavior:Win32/AMSI_Patch_T.B12` (ThreatID `2147915805`) sur les exécutions longues hors dossier exempté et tue le processus.
- Le patch AMSI classique `AmsiScanBuffer` n'est donc pas considéré comme furtif sur la VM surveillée ; ces loaders restent expérimentaux et ne sont **pas utilisés par défaut** par `run_peas`.
- `Loader.exe` du cours ne patche pas AMSI (uniquement ETW/unhooking) : `Assembly.Load` de winPEAS reste bloqué (`0x800700E1`).
- `NetLoader.exe` fonctionne avec winPEAS XOR depuis `C:\AD\Tools` exempté, mais est bloqué par signature s'il est écrit hors dossier exempté.
- `Seatbelt.exe` du cours est obfusqué et rejette les groupes standards (`all`, `system`, `user`, etc.) avec `Invalid command group` ; Seatbelt officiel téléchargé est bloqué au `Assembly.Load` par Defender.

### 3.3 Recommandation

Conserver PowerUp/PowerView en mémoire comme fallback fiable examen. Ne réactiver un chargement winPEAS par patch AMSI qu'après une méthode non détectée et validée sur snapshot propre.

## 4. Points de vigilance / dette technique

- `_run_seatbelt_mem` utilise encore `-group=all` et échoue sur le binaire du cours ; le fallback PowerUp passe avant dans le parcours normal, mais le code Seatbelt doit être corrigé ou retiré du chemin par défaut.
- La session live utilisée pendant les tests avait été lancée avant les derniers changements du launcher Invisi-Shell : les variables `COR_*` du worker n'étaient pas présentes et la clé HKCU du profiler était absente. Il faut valider un **bootstrap neuf** sur une session/snapshot examen sans `C:\AD\Tools`.
- Les loaders expérimentaux et `tools/Seatbelt.exe` sont conservés dans l'archive pour traçabilité ; ne pas les utiliser par défaut sur une VM surveillée.
- Les fichiers `.gz`/`.sha256` des binaires agent doivent être régénérés après toute reconstruction Go.
- Les binaires tiers de `tools/` peuvent déclencher l'antivirus à l'extraction ou à l'écriture ; c'est attendu pour les outils de lab.
- Aucun contrôle de version Git n'est présent dans le dossier exporté.

## 5. Backlog / idées à venir

Les identifiants `TODO-xxx` servent de références de suivi.

### Priorité P0 - Examen et fiabilité

- **TODO-001 - Valider un bootstrap complet sans `C:\AD\Tools`** : lancer une session neuve sur snapshot examen, vérifier `airdp opsec`, la présence des variables profiler/registre Invisi-Shell, le chargement des modules gzip et l'absence de dépendance au dossier exempté.
- **TODO-002 - Corriger ou remplacer Seatbelt** : trouver une version/des arguments valides (ou un binaire non détecté) et adapter `_run_seatbelt_mem` ; sinon retirer Seatbelt du chemin par défaut pour éviter un faux fallback.
- **TODO-003 - Explorer un bypass winPEAS sans patch AMSI détecté** : étude de bypass data-only / provider / chargement alternatif, validation sur snapshot propre avec contrôle des événements Defender (`AMSI_Patch_T`, `VirTool:MSIL/*`). Garder PowerUp comme défaut tant qu'aucune méthode n'est sûre.
- **TODO-004 - Ajouter des tests automatisés du parcours examen** : mocks de `_run_powerup`, `_load_powerup_memory_cmd`, `_try_exempt_winpeas`, `AIRDP_NO_EXEMPT`, vérification qu'aucun upload winPEAS n'est tenté quand PowerUp réussit.
- **TODO-005 - Tester le fallback sans modules préchargés** : simuler un worker neuf sans `Invoke-AllChecks`, vérifier le chargement dynamique `.ps1.gz` et la sortie complète.

### Priorité P1 - Fonctionnalités et robustesse

- **TODO-006 - Parser les résultats PowerUp** : transformer `Invoke-AllChecks` en findings structurés (JSON/CSV), ajouter les suggestions de privesc/playbooks et l'export dans le loot.
- **TODO-007 - Options `airdp peas`** : `--mode auto|powerup|winpeas|seatbelt`, `--timeout`, `--json`, `--quiet`, gestion explicite des arguments winPEAS vs fallback.
- **TODO-008 - Gateway multi-cibles** : tests de charge/concurrence, reconnexion après coupure, rotation token persistante, reprise d'état après redémarrage.
- **TODO-009 - Worker natif Windows** : vérifier l'encodage/codepage, l'annulation des arbres de processus, les jobs longs, les limites de mémoire/sortie.
- **TODO-010 - Transferts** : tester reprise après coupure réseau, gros fichiers, parallélisme, seuils de compression et ergonomie de progression.
- **TODO-011 - Coffre et journal** : permissions 600 sur `~/.airdp`, rotation/export/import du coffre, gestion de mot de passe, effacement sécurisé, audit des accès.
- **TODO-012 - Packaging/release** : fichier `VERSION`, génération reproductible des `.gz`/`.sha256`, `SHA256SUMS`, licence/notice tierce partie, script d'export propre sans caches ni secrets.

### Priorité P2 - Confort, diversité cibles et documentation

- **TODO-013 - Compatibilité Windows/EDR** : tester Windows 10/11/Server, PowerShell 5.1/7, ConstrainedLanguageMode, et si autorisé d'autres EDR (CrowdStrike, SentinelOne, Sophos) avec méthodologie non destructrice.
- **TODO-014 - UX console** : aide française/anglaise, complétion des options, historique, reprise de session, meilleure coloration et messages d'erreur.
- **TODO-015 - Nettoyage cible** : enrichir `airdp clean` pour supprimer les artefacts de staging/test, journaux temporaires et charges résiduelles.
- **TODO-016 - Pivot/SOCKS** : tests d'intégration ligolo/SOCKS, reconnexion, métriques et documentation des modes `auto|reverse|bind|rdp`.
- **TODO-017 - Documentation architecture** : schéma de flux détaillé, modèle de menace, guide examen pas à pas, FAQ dépannage RDP/Xvfb.
- **TODO-018 - Installateur multi-machine** : vérifier `install.sh` sur une machine vierge, chemins `PATH`, dépendances système et migration d'un `AIRDP_HOME` existant.

## 6. Nettoyage effectué avant export

- Suppression des artefacts de test dans `%TEMP%\airdp` sur la VM lab (`Loader.exe`, `airdp-loader-native.exe`, `airdp-helper.dll`, payloads XOR, journaux de test).
- Suppression des fichiers `airdp_helper_dbg.txt` et `airdp_helper_err.txt`.
- Suppression de la clé de test HKCU `CLSID\{2781761E-28E0-4109-99FE-B9D127C57AFE}` utilisée pour un test d'override AMSI.
- Nettoyage des journaux de test dans le partage de session hôte.
- Les caches Python (`__pycache__`, `*.pyc`) ne sont pas inclus dans l'archive d'export.

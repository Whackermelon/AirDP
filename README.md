# AirDP

AirDP transforme une session RDP Windows en console d'administration et d'audit pilotable depuis Linux : agent résident, shell PowerShell/natif, transferts de fichiers, tunnels, pivot, coffre de credentials, NetExec et playbooks AD/CTF.

> Usage strictement réservé aux environnements autorisés (labs AD, examen, missions avec périmètre signé). Ne pas utiliser sur des systèmes sans autorisation.

## État de cette exportation

- Export daté du **18 décembre 2026** (v1.2.0).
- Interface et messages principalement en **français**.
- Cible principale : **Linux (bash/X11)** vers **Windows via RDP**.
- Le paquet contient les sources Python/Go/PowerShell/C, les scripts Windows, les tests unitaires et les binaires précompilés nécessaires dans `tools/`.
- Les données d'exécution locales (`~/.airdp/`), les sessions, le coffre, les journaux, les credentials, les caches Python et les secrets VPN **ne sont pas inclus**.

## Prérequis

### Machine d'administration (Linux)

- Python 3.11+ avec les dépendances : `pip install -r requirements.txt` (cryptography, prompt_toolkit, pexpect, impacket).
- `xfreerdp3` ou `xfreerdp`.
- `nxc` (NetExec) pour le password spraying, l'extraction de secrets et l'énumération réseau.
- `Xvfb`, `xdotool`, `xclip` pour le mode headless/bootstrap et le presse-papiers.
- `import` (ImageMagick) pour les captures d'écran.
- `socat` pour certains chemins de pivot/relais.
- `iproute2` (`ip`) pour les interfaces VPN/pivot.
- `ligolo-ng` proxy optionnel pour `airdp pivot`.
- Go 1.20+ uniquement pour reconstruire les binaires Go (`relay/agentd`, `relay/nativeworker`, `relay/airdp-relay.go`).
- `dotnet` + SDK net48 et/ou `mingw` uniquement pour reconstruire les loaders expérimentaux dans `tools/loader_*` (les binaires précompilés sont fournis).

### Cible Windows

- Session RDP accessible avec un compte utilisateur autorisé.
- Partage de lecteur RDP redirigé par AirDP (`\\tsclient\airdp`).
- PowerShell 5.1 disponible (comportement par défaut de Windows 10/11/Server).
- Pour le fallback privesc en mémoire : aucun dossier exempté n'est requis ; les modules `PowerView.ps1.gz` et `PowerUp.ps1.gz` sont chargés en mémoire.

## Installation

```bash
cd AirDP
chmod +x airdp.py airdp install.sh
./install.sh
# ou directement :
python3 airdp.py --help
```

`install.sh` crée un lien `~/.local/bin/airdp` vers `airdp.py`. Ajoutez `~/.local/bin` au `PATH` si nécessaire.

Vérification de l'environnement :

```bash
airdp doctor
```

## Démarrage rapide

```bash
# Session RDP + bootstrap agent + shell interactif
airdp connect 'DOMAIN\user@192.168.100.42'

# Ou session en arrière-plan puis shell
airdp up 'user@192.168.100.42'
airdp shell
airdp status

# Console guidée / interactive complète
airdp interactive
# ou simplement
airdp
```

Le mot de passe RDP peut être fourni par `-p`, `AIRDP_PASSWORD`, ou demandé interactivement. Les credentials Windows pour NetExec/playbooks peuvent être fournis par `AIRDP_WIN_USER`, `AIRDP_WIN_PASS`, `AIRDP_WIN_DOMAIN`, ou via le coffre (`savecreds`, `creds`).

### Commandes CLI principales

```text
airdp up <target>                 démarrer RDP + agent en arrière-plan
airdp connect <target>            démarrer puis ouvrir le shell interactif
airdp shell [args]                shell Windows persistant
airdp exec [args]                 exécuter une commande Windows
airdp push|upload <local> [remote]
airdp pull|download <remote> [local]
airdp clip get|set|sync|stop
airdp pivot [target] up|down|status|log
airdp status|sessions|doctor|tools
airdp bootstrap [--force]
airdp down|stop
airdp memexec <outil|chemin> [args...]
airdp catalog [--json]
airdp report [--format md|html|json] [--output fichier]
airdp interactive
```

### Console AirDP (`airdp connect` / `airdp interactive`)

Commandes utiles :

```text
help / ?
status
exec <commande>
<commande>                         auto: natif cmd.exe si possible, sinon PowerShell
cmd|native <commande>              forcer le worker natif (cmd.exe)
par|parallel <commande>            worker PowerShell parallèle
privesc [module] [args]            modules: peas (défaut), winpeas, powerup, seatbelt
                                   (fenêtre terminal Kali dédiée ; --fg pour attendre dans la console)
bloodhound [args]                  SharpHound en mémoire (fenêtre terminal dédiée ; --fg pour attendre)
tasks / attach <id>                suivi des tâches longues (privesc, bloodhound, enum, kerberoast...)
memexec <outil|chemin> [args]      chargeur mémoire générique chiffré (.NET/PS1)
catalog                            catalogue d'outils mémoire (seatbelt, rubeus, sharpdpapi, ...)
report [md|html|json]              rapport de mission (loot, creds, playbooks, commandes)
recover                            reconnexion RDP/agent + reprise jobs + nettoyage
upload / download / push / pull
clip get | set <texte> | sync [sec] | stop
pivot up|down|status|log
bootstrap
bg <commande> / jobs / attach <id> / kill <id>
loot / modules / doctor / clean
portfwd add <lport> <host:port> | list | del <lport>
route list|add|del
socks5 start [port] | stop | status
sessions / use <n|target> / hop <user@host>
savecreds / loadcreds / profiles
creds [list|use <n>|clear|show]
playbook [list [--all]] | run <n|id|all> | done <n|id> | undo <n|id>
smb|ldap|winrm <args> / nxc <args>
ad <commande>
tickets [purge]
secrets <cible>
opsec
config [set <clé> <valeur>]
journal [n|search <txt>|encrypt [--delete]|decrypt]
setup
down / exit / quit
```

Les commandes locales se préfixent par `!` (ex. `!nxc smb ...`). Variables exposées dans le shell : `AIRDP_TARGET`, `AIRDP_WIN_USER`, `AIRDP_WIN_PASS`, `AIRDP_WIN_DOMAIN`, `WINUSER`, `WINPASS`, `WINDOM`.

## Architecture

```text
Linux : airdp.py / airdp_lib
  ├─ RDP xfreerdp (Xvfb ou GUI) + partage \\tsclient\airdp
  ├─ Gateway local multi-cibles (TLS, tokens rotatifs, ports persistants)
  ├─ AgentClient / tunnels / transferts / coffre / journal
  └─ CLI + console interactive

Windows (dans la session RDP) :
  ├─ airdp-launch.ps1 : prépare le staging, lance l'agent
  ├─ airdp-agentd.exe (Go) : agent résident, TLS pin, reconnexion, tunnels, FS
  │    ├─ worker PowerShell persistant (airdp-psworker.ps1)
  │    ├─ worker natif Go (airdp-native.exe, cmd.exe)
  │    └─ modules PowerShell gzip chargés en mémoire (PowerView/PowerUp)
  └─ Outils binaires dans tools/ (agent, loaders, SharpHound, winPEAS, etc.)
```

### Composants principaux

- `airdp_lib/proto.py` : framing binaire JSON/DATA length-prefixed, keepalive.
- `airdp_lib/agent.py` : client agent multiplexé, streaming, annulation, ping/status.
- `airdp_lib/gateway.py` : daemon gateway multi-cibles, un port API + un port agent, TLS cert/key, tokens persistants et rotation.
- `airdp_lib/broker.py` : gestion gateway/broker côté client et compatibilité.
- `airdp_lib/tunnel.py` : tunnels TCP/FS binaires, ack/window 4 Mo, `fs_stat`, `fs_list`.
- `airdp_lib/transfer.py` : push/pull agent avec reprise `.airdp.part`, SHA-256, zlib adaptatif, fallback HTTP/SMB/RDP.
- `airdp_lib/rdp.py` : lancement xfreerdp headless/GUI, staging gz+SHA, bootstrap agent, fermeture propre.
- `airdp_lib/playbook.py` : winPEAS, SharpHound, fallback AV/EDR examen (PowerUp/PowerView en mémoire), loot.
- `airdp_lib/nxc.py` : parsing NetExec et génération de playbooks.
- `airdp_lib/vault.py` : coffre credentials/playbooks, AES-GCM pour journaux.
- `airdp_lib/interactive.py` : console, complétion, journal, creds, playbooks, nettoyage RDP.
- `airdp_lib/memexec.py` : chargeur mémoire générique chiffré AES-256-CBC+HMAC (.NET/PS1), payload éphémère.
- `airdp_lib/catalog.py` : registre d'outils connus, auto-découverte `tools/extra/`, dispatch vers memexec.
- `airdp_lib/obfuscate.py` : obfuscation PowerShell (renommage fonctions, encodage chaînes, suppression commentaires).
- `airdp_lib/color.py` : coloration ANSI contextuelle AD/PowerView/privesc, détection droits dangereux.
- `airdp_lib/credstore.py` : stockage RDP chiffré AES-GCM local séparé du vault.
- `airdp_lib/report.py` : génération rapport de mission MD/HTML/JSON (loot, creds, playbooks, journal).
- `airdp_lib/resilience.py` : reconnexion auto, reprise jobs, nettoyage xfer, récupération mot de passe.
- `airdp_lib/tasks.py` : système de tâches longues, suivi log temps réel, ouverture terminal Kali.
- `airdp_lib/extras.py` : port forwarding, SOCKS5, journal chiffré, doctor, mise à jour modules.
- `relay/agentd/main.go` : agent Go (TLS pin, reconnexion, workers, tunnels, FS, transfert, zlib).
- `relay/nativeworker/main.go` : worker natif Go (`cmd.exe`, streaming, cancellation).
- `windows/airdp-launch.ps1` : staging/vérification SHA, préférence `InShellProf.dll`, lancement agent.
- `windows/airdp-psworker.ps1` : worker PowerShell persistant, streaming, modules gzip en mémoire.
- `windows/airdp-bootstrap.cmd` : lanceur Windows.
- `tools/` : binaires précompilés + sources des loaders expérimentaux + modules PowerShell.

## Fallback AV/EDR et mode examen

`airdp peas` ne dépend plus d'un dossier exempté :

1. Si `C:\AD\Tools` (ou `C:\AD`) est présent et inscriptible, AirDP peut utiliser `winPEASx64.exe` ou copier winPEAS dans ce dossier exempté (chemin lab).
2. Sinon, ou si l'exemption échoue, AirDP exécute automatiquement **PowerUp `Invoke-AllChecks`** via PowerShell en chargeant `PowerView.ps1.gz` et `PowerUp.ps1.gz` **en mémoire** (aucun `.exe`/`.ps1` détecté écrit sur disque cible), streame la sortie et sauvegarde le loot dans `~/.airdp/loot/`.
3. Le fallback vérifie aussi la présence d'`Invoke-AllChecks` et recharge les modules gzip en mémoire si le worker ne les a pas déjà.

Test de simulation sans exemption :

```bash
AIRDP_NO_EXEMPT=1 airdp peas
```

Résultat attendu sur la VM lab : PowerUp s'exécute en mémoire, rc=0, sortie sauvegardée, sans alerte Defender `AMSI_Patch_T`.

`airdp bloodhound` utilise par défaut `tools/sharphound-mem.zip`, un rebuild local de SharpHound 1.1.1 (source GPLv3, script `scripts/build-sharphound-mem.sh`) chargé intégralement en mémoire via PowerShell. Aucun `SharpHound.exe` n'est écrit sur la cible et aucun dossier exempté n'est requis ; le fallback disque reste disponible si nécessaire.

`airdp peas` utilise par défaut `tools/winpeas-mem.zip`, un rebuild local de winPEAS (source PEASS-ng, script `scripts/build-winpeas-mem.sh`) avec les marqueurs anti-VM/anti-sandbox neutralisés et les espaces de noms/chaînes renommés pour éviter les signatures AMSI. Le binaire est chargé en mémoire et exécuté sans écriture de `.exe` sur la cible ; PowerUp/PowerView en mémoire restent le fallback automatique.

### Chargeur mémoire générique et catalogue

`airdp memexec <outil|chemin> [args...]` (ou `airdp memexec --target user@host ...`) envoie un bundle ZIP chiffré AES-256-CBC avec un nom aléatoire dans `%TEMP%`, le déchiffre et l'exécute **entièrement en mémoire** via PowerShell, puis supprime le fichier chiffré, le wrapper et les logs de transport. Il supporte les assemblies .NET (`EntryPoint` ou type/méthode explicite, dépendances `.dll` préchargées, Costura) et les scripts `.ps1`.

`airdp catalog` liste les outils connus : `sharphound`, `winpeas`, `powerup`, `powerview`, `seatbelt`, `rubeus`, `sharpdpapi`, `sharpadws`, `adaclscan`, `safetykatz`, `mimikatz`. Pour les outils non embarqués, déposez le binaire dans `tools/extra/` (ex. `tools/extra/Rubeus.exe`, `tools/extra/ADACLScan.ps1`) ; ils sont auto-détectés par le catalogue. `mimikatz` natif n'est pas exécutable en mémoire par ce loader .NET (message explicite).

### Rapport, reprise et opsec

- `airdp report [--format md|html|json] [--output ...]` génère un rapport de mission à partir du loot, du journal, des jobs, des identifiants découverts (masqués) et des playbooks ; sortie par défaut dans `~/.airdp/reports/` en mode `0600`.
- `airdp recover` / commande console `recover` : reconnecte RDP/agent, restaure clipboard, nettoie les fichiers `share/xfer` anciens et les artefacts temporaires Windows, puis relance les jobs d'arrière-plan interrompus. Le watchdog tente aussi la reconnexion automatique si un mot de passe RDP est disponible (`AIRDP_PASSWORD`, `AIRDP_RDP_PASSWORD` ou coffre déverrouillé).
- `airdp clean` / console `clean [--all]` : supprime les artefacts mémoire/temporaires Windows et les fichiers de transfert; `--all` arrête aussi les processus de staging et supprime le dossier de staging.

### Note importante sur les loaders AMSI/ETW

Les loaders expérimentaux `tools/airdp-loader-native.exe`, `tools/airdp-loader.exe`, `tools/airdp-helper.dll` et les sources associées ont permis de valider le chargement mémoire de winPEAS 2022 XOR, mais le patch classique d'`AmsiScanBuffer` déclenche **Defender `Behavior:Win32/AMSI_Patch_T.B12` (ThreatID 2147915805)** sur les exécutions longues hors dossier exempté. Ils ne sont donc **pas utilisés par défaut** pour l'examen. Le fallback par défaut est PowerUp/PowerView en mémoire.

Un rebuild `tools/seatbelt-mem.zip` (source GhostPack Seatbelt, script `scripts/build-seatbelt-mem.sh`) est fourni pour le catalogue mémoire et le fallback Seatbelt ; le `Seatbelt.exe` d'origine du lab peut être ignoré s'il rejette les groupes standards.

## Variables d'environnement utiles

| Variable | Usage |
|---|---|
| `AIRDP_HOME` | dossier d'état local (défaut `~/.airdp`) |
| `AIRDP_PASSWORD` | mot de passe RDP (sinon `-p` ou prompt) |
| `AIRDP_NO_SAVE_RDP` | `1` pour ne pas mémoriser chiffré le mot de passe RDP après connexion |
| `AIRDP_FREERDP` | chemin/commande xfreerdp personnalisée |
| `AIRDP_FREERDP_ARGS` | arguments additionnels xfreerdp |
| `AIRDP_WIN_USER`, `AIRDP_WIN_PASS`, `AIRDP_WIN_DOMAIN` | credentials Windows pour nxc/playbooks |
| `AIRDP_VAULT_PASSWORD` | mot de passe du coffre/journal |
| `AIRDP_NO_EXEMPT` | `1` pour ignorer `C:\AD\Tools` et tester le parcours examen |
| `AIRDP_WIN_STAGE` | dossier de staging Windows (défaut `%TEMP%\airdp`) |
| `AIRDP_TOKEN_ROTATE_SECS` | intervalle de rotation token gateway (défaut 300 s) |
| `AIRDP_BROKER_HOST`, `AIRDP_BROKER_BIND` | adresse/port du gateway local |
| `AIRDP_KALI_IP`, `AIRDP_LIGOLO_PROXY` | paramètres pivot/transfert |
| `AIRDP_TARGET` | cible active exposée dans la console |
| `AIRDP_DEBUG` | `1` pour activer le debug logging dans `~/.airdp/logs/debug.log` |
| `AIRDP_COLOR` | `0`/`false` pour désactiver la coloration ANSI ; `NO_COLOR` est aussi respecté |
| `AIRDP_FORCE_COLOR` | `1` pour forcer la coloration même hors TTY |
| `AIRDP_NO_OBFUSCATE` | `1` pour désactiver l'obfuscation automatique des scripts PowerShell |
| `AIRDP_NO_TERM` | `1` pour ne pas ouvrir de fenêtre terminal pour les tâches longues |
| `AIRDP_TERM_GEOMETRY` | géométrie fenêtre tâches (défaut `1000x620+80+80`, `0` pour désactiver) |
| `AIRDP_ALLOW_AMSI_PATCH` | non utilisé par défaut ; réservé aux tests explicites de loader |

## Reconstruction des binaires

Depuis la racine du projet :

```bash
# Agent Go principal
go build -o tools/airdp-agentd.exe ./relay/agentd

# Worker natif
go build -o tools/airdp-native.exe ./relay/nativeworker

# Ancien relais (compatibilité)
go build -o tools/airdp-relay.exe ./relay/airdp-relay.go
```

Les fichiers `.gz` et `.sha256` de `tools/airdp-agentd.exe.gz` et `tools/airdp-native.exe.gz` sont utilisés par le staging RDP. Après reconstruction, régénérez-les (ou utilisez les utilitaires de staging du projet) pour que les hashes correspondent.

Reconstruction optionnelle du helper .NET (nécessite le SDK .NET + références net48) :

```bash
dotnet build tools/helper_src/AirDpHelper.csproj -c Release
```

Reconstruction optionnelle du loader C avec `mingw-w64` :

```bash
x86_64-w64-mingw32-gcc tools/loader_c/loader.c -O2 -s -o tools/airdp-loader-native.exe
```

## Tests

```bash
python3 tests/test_airdp.py -v
```

La suite couvre notamment : transport RDP/TCP, reconnexion agent/worker, staging gz/SHA, tunnels/transferts/SOCKS/port-forward, gateway multi-cibles + rotation token, reprise de session active, nettoyage RDP sur `exit`/Ctrl+C, vault, parsing NetExec/playbooks, wrapper et transferts HTTP avec reprise.

Validation manuelle effectuée sur VM lab :

- session RDP + agent Go + workers PowerShell/natif ;
- transferts push/pull et reprise ;
- `C:\AD\Tools` exempté et fallback winPEAS ;
- `AIRDP_NO_EXEMPT=1` + fallback PowerUp/PowerView en mémoire : rc=0, loot sauvegardé, pas d'alerte AMSI_Patch_T ;
- chargement des modules gzip en mémoire et `Invoke-AllChecks` ;
- contrôle de la session active et nettoyage des artefacts de test.

## Sécurité et limites

- AirDP stocke l'état de session, les journaux et le coffre sous `~/.airdp` (ou `AIRDP_HOME`). Protégez ce dossier et ne le copiez pas dans l'archive d'export.
- Le coffre et les journaux chiffrés utilisent AES-GCM via le module `vault`.
- Les binaires de `tools/` proviennent d'outils tiers de sécurité offensive et peuvent être détectés par Defender/EDR ; leur présence dans l'archive est intentionnelle pour le lab et doit être manipulée conformément à votre périmètre.
- `winPEAS` et certains binaires offensifs déclenchent des alertes Defender ; le chemin examen par défaut privilégie les scripts PowerShell chargés en mémoire via modules gzip.
- Les loaders AMSI/ETW ne sont pas garantis furtifs et ne doivent pas être utilisés par défaut sur une VM surveillée.
- Aucun secret VPN, credentials ou session réelle n'est inclus dans ce paquet.

## Fichiers de suivi et roadmap

- `README.md` : ce document.
- `SUIVI.md` : historique complet des modifications/ajouts, décisions techniques, état AV/EDR, tests effectués et backlog des évolutions à venir.

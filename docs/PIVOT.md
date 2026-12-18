# Pivot Ligolo-ng (AirDP)

## Modes disponibles

| Mode | Usage | Prérequis |
|---|---|---|
| `auto` | tente `reverse`, puis bascule `rdp` | agent Windows joignable |
| `reverse` | l'agent Windows se connecte à Kali | Kali joignable depuis Windows |
| `bind` | Kali se connecte à l'agent Windows | port `--bind-port` ouvert côté Windows |
| `rdp` | tunnel via le partage RDP `\\tsclient\airdp\rt` | session RDP active |

## Commandes

```bash
airdp pivot up
airdp pivot up --mode rdp
airdp pivot doctor
airdp pivot status
airdp pivot log
airdp pivot down
```

## Diagnostic

`airdp pivot doctor [--json]` vérifie :
- présence et exécution du proxy ligolo ;
- présence de `agent.exe`, `airdp-relay.exe` et `pexpect` ;
- joignabilité de l'agent Windows ;
- droits sudo/root et `sudo -n` ;
- test `reverse` Windows → Kali ;
- état du pivot courant et routes réseau.

`airdp pivot doctor` propose un mode (`reverse` ou `rdp`) selon le test réseau.

## Fonctionnement automatique

- Le daemon pivot mémorise les routes dans `~/.airdp/sessions/<cible>/routes_backup.json`.
- En cas de perte du proxy/agent, le daemon tente une reconnexion ligolo et redémarre le relais/tunnel.
- À l'arrêt, l'interface est supprimée et les routes sauvegardées sont restaurées.
- Le relais Windows `airdp-relay.exe` utilise les options `-listen`, `-share`, `-segment`, `-max-segments`, `-chunk`.

## Dépannage

- `proxy introuvable` : installer ligolo-ng ou passer `--proxy-bin /chemin/proxy`.
- `agent did not connect` en `reverse` : vérifier pare-feu Windows/Kali puis laisser `auto` basculer en `rdp`.
- `rdp` : vérifier que `airdp-relay.exe` existe dans `tools/` et que le partage RDP est monté.
- Vérifier l'intégrité des binaires avec `airdp tools --verify`.

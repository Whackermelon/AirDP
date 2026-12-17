#!/usr/bin/env bash
set -e
DIR="$(cd "$(dirname "$0")" && pwd)"
BIN="$HOME/.local/bin"
mkdir -p "$BIN"
chmod +x "$DIR/airdp.py" "$DIR/airdp"
ln -sf "$DIR/airdp.py" "$BIN/airdp"
echo "AirDP installé: $BIN/airdp"
if ! echo ":$PATH:" | grep -q ":$BIN:"; then
  echo "Ajoutez $BIN au PATH."
fi

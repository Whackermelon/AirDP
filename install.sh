#!/usr/bin/env bash
set -e
DIR="$(cd "$(dirname "$0")" && pwd)"
BIN="$HOME/.local/bin"

# ---------- couleurs ----------
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
ok()   { echo -e "${GREEN}[OK]${NC}   $1"; }
warn() { echo -e "${YELLOW}[WARN]${NC} $1"; }
fail() { echo -e "${RED}[FAIL]${NC} $1"; }

# ---------- détection du gestionnaire de paquets ----------
install_pkg() {
    if command -v apt-get &>/dev/null; then
        sudo apt-get install -y "$@"
    elif command -v pacman &>/dev/null; then
        sudo pacman -S --noconfirm "$@"
    elif command -v dnf &>/dev/null; then
        sudo dnf install -y "$@"
    else
        fail "Gestionnaire de paquets non détecté — installez manuellement : $*"
        return 1
    fi
}

ask_install() {
    local name="$1"; shift
    local pkgs=("$@")
    echo ""
    read -rp "  → Installer $name (${pkgs[*]}) ? [O/n] " ans
    case "${ans,,}" in
        ""|o|oui|y|yes) install_pkg "${pkgs[@]}" ;;
        *) warn "$name ignoré — à installer manuellement" ;;
    esac
}

echo "=== Installation AirDP ==="
echo ""

# ---------- 1. lien symbolique ----------
mkdir -p "$BIN"
chmod +x "$DIR/airdp.py" "$DIR/airdp"
ln -sf "$DIR/airdp.py" "$BIN/airdp"
ok "Lien $BIN/airdp → airdp.py"

# ---------- 2. dépendances Python ----------
echo ""
echo "--- Dépendances Python ---"
if pip install -r "$DIR/requirements.txt" 2>/dev/null \
    || pip install --user -r "$DIR/requirements.txt" 2>/dev/null \
    || pip3 install --user -r "$DIR/requirements.txt" 2>/dev/null; then
    ok "Dépendances Python installées (requirements.txt)"
else
    fail "pip install a échoué — installez pip et relancez"
    exit 1
fi

# ---------- 3. prérequis externes ----------
echo ""
echo "--- Prérequis externes ---"
MISSING=()

# xfreerdp (essentiel)
if command -v xfreerdp3 &>/dev/null; then
    ok "xfreerdp3 trouvé : $(command -v xfreerdp3)"
elif command -v xfreerdp &>/dev/null; then
    ok "xfreerdp trouvé : $(command -v xfreerdp)"
else
    fail "xfreerdp non trouvé (essentiel pour les sessions RDP)"
    MISSING+=("xfreerdp")
fi

# nxc / netexec (spray, secrets, enum réseau)
if command -v nxc &>/dev/null; then
    ok "nxc (NetExec) trouvé : $(command -v nxc)"
elif command -v netexec &>/dev/null; then
    ok "netexec trouvé : $(command -v netexec)"
else
    warn "nxc (NetExec) non trouvé (spray, secrets, enum)"
    MISSING+=("nxc")
fi

# Xvfb (headless/bootstrap)
if command -v Xvfb &>/dev/null; then
    ok "Xvfb trouvé"
else
    warn "Xvfb non trouvé (mode headless/bootstrap)"
    MISSING+=("Xvfb")
fi

# xdotool (bootstrap, input automation)
if command -v xdotool &>/dev/null; then
    ok "xdotool trouvé"
else
    warn "xdotool non trouvé (bootstrap, automatisation)"
    MISSING+=("xdotool")
fi

# xclip (presse-papiers)
if command -v xclip &>/dev/null; then
    ok "xclip trouvé"
else
    warn "xclip non trouvé (presse-papiers)"
    MISSING+=("xclip")
fi

# import (ImageMagick, screenshots)
if command -v import &>/dev/null; then
    ok "import (ImageMagick) trouvé"
else
    warn "import non trouvé (captures d'écran)"
    MISSING+=("imagemagick")
fi

# socat (relais/pivot)
if command -v socat &>/dev/null; then
    ok "socat trouvé"
else
    warn "socat non trouvé (relais réseau)"
    MISSING+=("socat")
fi

# ip (iproute2)
if command -v ip &>/dev/null; then
    ok "ip (iproute2) trouvé"
else
    warn "ip non trouvé (interfaces réseau)"
    MISSING+=("iproute2")
fi

# ---------- 4. proposition d'installation ----------
if [ ${#MISSING[@]} -gt 0 ]; then
    echo ""
    echo "--- Outils manquants : ${MISSING[*]} ---"

    # mapping nom logique → paquet apt/pacman
    declare -A PKG_APT=(
        [xfreerdp]="freerdp3-x11"
        [nxc]="pipx:netexec"
        [Xvfb]="xvfb"
        [xdotool]="xdotool"
        [xclip]="xclip"
        [imagemagick]="imagemagick"
        [socat]="socat"
        [iproute2]="iproute2"
    )

    APT_PKGS=()
    PIPX_PKGS=()
    for m in "${MISSING[@]}"; do
        pkg="${PKG_APT[$m]}"
        if [[ "$pkg" == pipx:* ]]; then
            PIPX_PKGS+=("${pkg#pipx:}")
        elif [ -n "$pkg" ]; then
            APT_PKGS+=("$pkg")
        fi
    done

    if [ ${#APT_PKGS[@]} -gt 0 ]; then
        ask_install "paquets système" "${APT_PKGS[@]}"
    fi

    for pp in "${PIPX_PKGS[@]}"; do
        if command -v pipx &>/dev/null; then
            echo ""
            read -rp "  → Installer $pp via pipx ? [O/n] " ans
            case "${ans,,}" in
                ""|o|oui|y|yes) pipx install "$pp" ;;
                *) warn "$pp ignoré" ;;
            esac
        elif command -v pip &>/dev/null || command -v pip3 &>/dev/null; then
            echo ""
            read -rp "  → Installer $pp via pip ? [O/n] " ans
            case "${ans,,}" in
                ""|o|oui|y|yes) pip install "$pp" 2>/dev/null || pip3 install --user "$pp" ;;
                *) warn "$pp ignoré" ;;
            esac
        else
            warn "$pp : ni pipx ni pip trouvé, installez-le manuellement"
        fi
    done
else
    echo ""
    ok "Tous les prérequis externes sont présents"
fi

# ---------- 5. PATH ----------
echo ""
if ! echo ":$PATH:" | grep -q ":$BIN:"; then
    warn "$BIN n'est pas dans le PATH — ajoutez-le à votre .bashrc/.zshrc :"
    echo "    export PATH=\"\$HOME/.local/bin:\$PATH\""
else
    ok "$BIN est dans le PATH"
fi

echo ""
echo "=== Installation terminée ==="
echo "  Lancez : airdp doctor     (vérification complète)"
echo "           airdp --help      (aide)"

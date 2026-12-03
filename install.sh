#!/usr/bin/env bash
set -euo pipefail

REPO_URL="${V2RAYN_RISK_TRAY_URL:-https://raw.githubusercontent.com/mteen1/network-risk-detector/master}"
DATA_HOME="${XDG_DATA_HOME:-$HOME/.local/share}"
INSTALL_DIR="$DATA_HOME/v2rayn-risk-tray"
SERVICE_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
EXTENSION_ID="risk-tray@tabdeal"
EXTENSION_DIR="$DATA_HOME/gnome-shell/extensions/$EXTENSION_ID"
SCHEMA="org.gnome.shell.extensions.v2rayn-risk-tray.gschema.xml"

if ! command -v curl >/dev/null 2>&1; then
  echo "curl is required. Install it with: sudo apt install curl" >&2
  exit 1
fi

install_packages() {
  if ! command -v apt-get >/dev/null 2>&1; then
    return
  fi

  local package
  local -a missing=()
  for package in "$@"; do
    dpkg-query -W -f='${Status}' "$package" 2>/dev/null | grep -q 'install ok installed' || missing+=("$package")
  done
  if ((${#missing[@]})); then
    sudo apt-get install -y "${missing[@]}"
  fi
}

staging=$(mktemp -d)
trap 'rm -rf -- "$staging"' EXIT

if [[ ":${XDG_CURRENT_DESKTOP:-}:" == *:GNOME:* ]]; then
  install_packages libglib2.0-bin gir1.2-soup-3.0
  mkdir -p "$staging/schemas"
  curl -fsSL "$REPO_URL/$EXTENSION_ID/extension.js" -o "$staging/extension.js"
  curl -fsSL "$REPO_URL/$EXTENSION_ID/lookup.js" -o "$staging/lookup.js"
  curl -fsSL "$REPO_URL/$EXTENSION_ID/metadata.json" -o "$staging/metadata.json"
  curl -fsSL "$REPO_URL/$EXTENSION_ID/schemas/$SCHEMA" -o "$staging/schemas/$SCHEMA"
  glib-compile-schemas --strict "$staging/schemas"

  install -d "$EXTENSION_DIR/schemas"
  install -m 644 "$staging/extension.js" "$staging/metadata.json" \
    "$staging/lookup.js" "$EXTENSION_DIR/"
  install -m 644 "$staging/schemas/$SCHEMA" "$staging/schemas/gschemas.compiled" "$EXTENSION_DIR/schemas/"

  if [[ $(systemctl --user show -p LoadState --value v2rayn-risk-tray.service) == loaded ]]; then
    systemctl --user disable --now v2rayn-risk-tray.service
  fi
  if gnome-extensions enable "$EXTENSION_ID" 2>/dev/null; then
    echo "Network Risk Detector installed. Log out and back in if GNOME is still showing an older version."
  else
    echo "Network Risk Detector installed. Log out and back in, then enable it in the Extensions app."
  fi
  exit 0
fi

install_packages python3-gi fonts-noto-color-emoji gir1.2-gtk-3.0 libayatana-appindicator3-1
curl -fsSL "$REPO_URL/v2rayn-risk-tray.py" -o "$staging/v2rayn-risk-tray.py"
curl -fsSL "$REPO_URL/systemd/v2rayn-risk-tray.service" -o "$staging/v2rayn-risk-tray.service"
mkdir -p "$INSTALL_DIR" "$SERVICE_DIR"
install -m 755 "$staging/v2rayn-risk-tray.py" "$INSTALL_DIR/"
sed "s|@INSTALL_DIR@|$INSTALL_DIR|g" "$staging/v2rayn-risk-tray.service" > "$SERVICE_DIR/v2rayn-risk-tray.service"

systemctl --user daemon-reload
systemctl --user enable --now v2rayn-risk-tray.service
echo "Network Risk Detector installed and started."

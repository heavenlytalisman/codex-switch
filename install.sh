#!/usr/bin/env bash
set -euo pipefail

repo="heavenlytalisman/codex-switch"
arch="$(uname -m)"
if [ "$arch" != "x86_64" ]; then
    echo "Unsupported architecture: $arch (prebuilt binary is x86_64; build from source with cargo build --release)" >&2
    exit 1
fi

install_dir="${HOME}/.local/bin"
app_dir="${HOME}/.local/share/applications"
bin_path="${install_dir}/codex-switch"
desktop_path="${app_dir}/codex-switch.desktop"

mkdir -p "$install_dir" "$app_dir"

release_json="$(curl -fsSL --proto '=https' --tlsv1.2 -H 'User-Agent: codex-switch-installer' \
    "https://api.github.com/repos/${repo}/releases/latest")"

download_url="$(printf '%s\n' "$release_json" \
    | grep -Eo '"browser_download_url":[[:space:]]*"https://github\.com/heavenlytalisman/codex-switch/releases/download/[^"]*/codex-switch-linux-x86_64"' \
    | head -n 1 \
    | sed -E 's/.*"([^"]+)"$/\1/')"

if [ -z "$download_url" ]; then
    echo "codex-switch-linux-x86_64 asset not found in latest release of ${repo}" >&2
    exit 1
fi

echo "Downloading ${download_url}..."
tmp_bin="$(mktemp "${install_dir}/.codex-switch.XXXXXX")"
trap 'rm -f "$tmp_bin"' EXIT
curl -fsSL --proto '=https' --tlsv1.2 "$download_url" -o "$tmp_bin"
chmod 0755 "$tmp_bin"
mv -f "$tmp_bin" "$bin_path"

cat > "$desktop_path" <<EOF
[Desktop Entry]
Type=Application
Name=Codex Switch
Comment=Profile switcher for OpenAI / ChatGPT Codex accounts
Exec=${bin_path}
Terminal=false
Categories=Development;Utility;
EOF

echo "Installed Codex Switch to ${bin_path}"
echo "Desktop entry created at ${desktop_path}"
case ":${PATH}:" in
    *":${install_dir}:"*) ;;
    *) echo "Note: add ${install_dir} to your PATH to run 'codex-switch' from a shell." ;;
esac

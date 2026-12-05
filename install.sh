#!/usr/bin/env bash
# The Linux, OpenWrt and server install moved to alirezaiwisi1/AROPL-VPN-Desktop.
# shortcut: kept as a forwarder so `curl .../AROPL-VPN/main/install.sh | bash`
# and `arman-vpn update` on existing servers keep working; drop once they moved.
set -euo pipefail
curl -fsSL https://raw.githubusercontent.com/alirezaiwisi1/AROPL-VPN-Desktop/main/install.sh | bash -s -- "$@"

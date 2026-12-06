#!/usr/bin/env bash
# Sharur SAIC - scripts/web/permisos_herramientas.sh
#
# La web no corre como root. arp-scan y nmap necesitan sockets crudos: este
# script les da las capacidades de red (setcap) una sola vez. Sharur llama a
# nmap con --privileged para que las use.
#
# Uso:  sudo scripts/web/permisos_herramientas.sh
#
# Ojo: cualquier usuario de la notebook puede usar esas herramientas con esos
# permisos. En una notebook dedicada a Sharur es aceptable; para quitarlos:
#   sudo setcap -r $(readlink -f $(command -v nmap))
set -euo pipefail
if [ "$(id -u)" -ne 0 ]; then
  echo "Ejecutalo con sudo:  sudo $0"
  exit 1
fi
for herramienta in arp-scan nmap; do
  ruta=$(command -v "$herramienta" || true)
  if [ -z "$ruta" ]; then
    echo "[!] $herramienta no está instalado (sudo apt install $herramienta)"
    continue
  fi
  ruta=$(readlink -f "$ruta")
  setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip "$ruta"
  echo "[+] $(getcap "$ruta")"
done

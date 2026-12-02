#!/usr/bin/env bash
# Sharur SAIC - scripts/web/generar_certificado.sh
#
# Certificado HTTPS para la web. Sólo hace falta para entrar desde otras PCs
# de la red local (WEB_HOST=0.0.0.0); desde la propia notebook alcanza con HTTP.
#
# Uso (desde la raíz del repo):
#     scripts/web/generar_certificado.sh            # IPs actuales de la notebook
#     scripts/web/generar_certificado.sh 192.168.10.20
#
# Crea en certs/:
#   sharur-ca.crt               autoridad propia: se instala en los navegadores de las PCs
#   sharur-web.crt / .key       certificado de la web (localhost, nombre de la notebook y las IPs)
# La autoridad se reutiliza si ya existe: si cambia la IP, se vuelve a ejecutar y las PCs
# no tienen que reinstalar nada.
set -euo pipefail
cd "$(dirname "$0")/../.."
mkdir -p certs && chmod 700 certs

NOMBRE=$(hostname)
SAN="DNS:localhost,DNS:${NOMBRE},DNS:${NOMBRE}.local,IP:127.0.0.1"
if [ "$#" -gt 0 ]; then
  IPS=("$@")
else
  mapfile -t IPS < <(ip -4 -o addr show scope global | awk '{split($4, a, "/"); print a[1]}')
fi
for ip in "${IPS[@]}"; do SAN="${SAN},IP:${ip}"; done

if [ ! -f certs/sharur-ca.key ]; then
  openssl req -x509 -new -nodes -newkey rsa:3072 -days 3650 -subj "/CN=Sharur CA - SAIC" \
    -keyout certs/sharur-ca.key -out certs/sharur-ca.crt 2>/dev/null
  echo "[+] Autoridad creada: certs/sharur-ca.crt"
fi
openssl req -new -nodes -newkey rsa:3072 -subj "/CN=sharur-web" \
  -keyout certs/sharur-web.key -out certs/sharur-web.csr 2>/dev/null
printf "subjectAltName=%s\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n" "$SAN" > certs/sharur-web.ext
openssl x509 -req -in certs/sharur-web.csr -CA certs/sharur-ca.crt -CAkey certs/sharur-ca.key \
  -CAcreateserial -days 825 -out certs/sharur-web.crt -extfile certs/sharur-web.ext 2>/dev/null
rm -f certs/sharur-web.csr certs/sharur-web.ext
chmod 600 certs/*.key

echo "[+] Certificado de la web para: ${SAN}"
echo
echo "En el .env:"
echo "  WEB_CERTIFICADO=certs/sharur-web.crt"
echo "  WEB_CLAVE_CERTIFICADO=certs/sharur-web.key"
echo "En cada PC que entre a la web: instalar certs/sharur-ca.crt como autoridad de confianza del navegador."

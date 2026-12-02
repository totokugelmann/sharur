"""
Sharur SAIC - app/services/red_service.py

Interfaces de red de la notebook, para que el operador elija en cuál está
la red del imputado (la "red de trabajo").

Antes, Sharur escaneaba la red de la interfaz que sale a internet y le
ponía /24. Con dos redes a la vez (la institucional y la VPN hacia el
domicilio) podía escanear la red equivocada y registrarla como la del
imputado. Ahora la red se elige, y la elección queda en la cadena.
"""
import ipaddress
import json
import subprocess
from dataclasses import asdict, dataclass
from typing import Optional

PREFIJO_MINIMO = 22   # redes más grandes que /22 (1024 direcciones) se acotan a la /24 de la notebook


@dataclass
class Interfaz:
    nombre: str
    ip: str
    prefijo: int
    red: str                 # red completa de la interfaz, ej. 192.168.1.0/24
    a_escanear: str          # lo que se escanea (la red, o su /24 si es muy grande)
    gateway: Optional[str]   # puerta de enlace por esta interfaz, si tiene
    ruta_por_defecto: bool   # es la que sale a internet
    mac: str
    capa2: bool              # Ethernet / Wi-Fi: arp-scan funciona; un túnel IP (tun) no
    activa: bool

    def a_dict(self) -> dict:
        return asdict(self)


def _ejecutar_ip(argumentos: list[str]) -> list:
    salida = subprocess.run(["ip", "-j", *argumentos], capture_output=True, text=True, timeout=10, check=True)
    return json.loads(salida.stdout or "[]")


def parsear(enlaces: list, rutas: list) -> list[Interfaz]:
    """Arma las interfaces a partir de `ip -j addr show` y `ip -j -4 route show`."""
    gateways, por_defecto = {}, set()
    for r in rutas:
        if r.get("dst") == "default" and r.get("dev"):
            por_defecto.add(r["dev"])
            if r.get("gateway"):
                gateways.setdefault(r["dev"], r["gateway"])

    interfaces = []
    for e in enlaces:
        if e.get("link_type") == "loopback" or "LOOPBACK" in e.get("flags", []):
            continue
        for a in e.get("addr_info", []):
            if a.get("family") != "inet" or a.get("scope") == "host":
                continue
            interfaz = ipaddress.ip_interface(f"{a['local']}/{a['prefixlen']}")
            red = interfaz.network
            a_escanear = red if red.prefixlen >= PREFIJO_MINIMO else \
                ipaddress.ip_interface(f"{a['local']}/24").network
            interfaces.append(Interfaz(
                nombre=e["ifname"], ip=a["local"], prefijo=a["prefixlen"], red=str(red),
                a_escanear=str(a_escanear), gateway=gateways.get(e["ifname"]),
                ruta_por_defecto=e["ifname"] in por_defecto, mac=e.get("address", ""),
                capa2=e.get("link_type") == "ether",
                activa="UP" in e.get("flags", []) and e.get("operstate") in ("UP", "UNKNOWN"),
            ))
    return interfaces


def interfaces() -> list[Interfaz]:
    try:
        return parsear(_ejecutar_ip(["addr", "show"]), _ejecutar_ip(["-4", "route", "show"]))
    except (OSError, subprocess.SubprocessError, ValueError):
        return []


def buscar(nombre: str) -> Optional[Interfaz]:
    return next((i for i in interfaces() if i.nombre == nombre), None)

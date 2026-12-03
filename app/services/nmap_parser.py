"""
Sharur SAIC - app/services/nmap_parser.py

Parseo determinista de la salida de nmap (-sV): por cada puerto abierto,
el servicio, el producto y la version, y la linea tal cual (la cita de
los hallazgos). Con eso se buscan los CVE en la NVD por producto+version,
sin depender de que el modelo "recuerde" el identificador.
"""

import re
from dataclasses import dataclass

_PUERTO_RE = re.compile(r"^(\d+)/(tcp|udp)\s+open(?:\|filtered)?\s+(\S+)\s*(.*)$")
_VERSION_RE = re.compile(r"^v?\d")


@dataclass
class PuertoNmap:
    puerto: int
    protocolo: str
    servicio: str
    producto: str = ""
    version: str = ""
    linea: str = ""


def _separar_producto_version(resto: str) -> tuple[str, str]:
    """'Apache httpd 2.2.8 ((Ubuntu) DAV/2)' -> ('Apache httpd', '2.2.8')."""
    tokens = resto.split()
    for i, tok in enumerate(tokens):
        if _VERSION_RE.match(tok):
            return " ".join(tokens[:i]).strip(), tok
    return " ".join(tokens).strip(), ""


def parsear_nmap(salida: str) -> list[PuertoNmap]:
    puertos: list[PuertoNmap] = []
    for crudo in salida.splitlines():
        m = _PUERTO_RE.match(crudo.strip())
        if m:
            numero, proto, servicio, resto = m.groups()
            producto, version = _separar_producto_version(resto)
            puertos.append(PuertoNmap(
                puerto=int(numero), protocolo=proto, servicio=servicio,
                producto=producto, version=version, linea=crudo.strip(),
            ))
    return puertos

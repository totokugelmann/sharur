"""
Sharur SAIC - app/services/triage_service.py

Triage de la red local por reglas fijas, sin modelo de lenguaje.

Cada equipo detectado se clasifica con señales observables y verificables
(puerta de enlace, MAC aleatoria, puertos clave y fabricante de la placa de
red). La misma entrada produce siempre la misma clasificacion, y cada
clasificacion lista las señales que la sostienen. La decision de que equipo
es objetivo la toma el operador, con motivo, y queda en la cadena.

Se reemplazo la clasificacion por IA porque, probada en una red real, el
modelo de 4B se contradecia, no aplicaba sus propias reglas y daba
respuestas distintas para equipos con los mismos datos.
"""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field
from typing import Optional

from sqlalchemy.orm import Session

from app.models.auditoria import TipoEvento
from app.models.dispositivo import Dispositivo, EstadoDispositivo
from app.services import auditoria_service

METODO = "reglas-v1"

# ── Tipos posibles (lista cerrada) ──────────────────────────────────
ROUTER = "Router o puerta de enlace"
EQUIPO_RED = "Router, módem o decodificador del proveedor"
MOVIL = "Celular o tablet"
IPHONE = "iPhone o iPad"
GOOGLE_CAST = "Chromecast, Android TV o decodificador"
APPLE_TV = "Apple TV o Mac (AirPlay)"
CAMARA = "Cámara IP o grabador"
IMPRESORA = "Impresora"
PC_WINDOWS = "PC con Windows o servidor de archivos"
PC = "PC o notebook"
VM = "Máquina virtual"
APPLE = "Dispositivo Apple"
ELECTRONICA = "Celular, tablet o TV"
CEL_O_RED = "Celular o equipo de red"
MICRO = "Microcomputadora (Raspberry Pi)"
SIN_CLASIFICAR = "Sin clasificar"

_ORDEN_CONFIANZA = {"alta": 3, "media": 2, "baja": 1}

# Puertos clave: (puertos, tipo, confianza, texto de la señal)
_REGLAS_PUERTOS = [
    ({62078}, IPHONE, "alta", "puerto 62078 abierto (sincronización de iPhone/iPad)"),
    ({8008, 8009}, GOOGLE_CAST, "alta", "puerto 8008/8009 abierto (Google Cast)"),
    ({9100}, IMPRESORA, "alta", "puerto 9100 abierto (impresión directa)"),
    ({631}, IMPRESORA, "media", "puerto 631 abierto (IPP/CUPS)"),
    ({554}, CAMARA, "media", "puerto 554 abierto (RTSP, video)"),
    ({7000}, APPLE_TV, "media", "puerto 7000 abierto (AirPlay)"),
    ({445, 139}, PC_WINDOWS, "media", "puerto 445/139 abierto (SMB/NetBIOS)"),
]

# Fabricante de la placa de red: (palabras, tipo, confianza)
_REGLAS_FABRICANTE = [
    (("vmware", "virtualbox", "pcs systemtechnik", "qemu", "xensource", "parallels"), VM, "alta"),
    (("raspberry",), MICRO, "media"),
    (("sagemcom", "arris", "technicolor", "askey", "mitrastar", "cybertan", "sercomm"), EQUIPO_RED, "media"),
    (("intelbras", "tp-link", "mikrotik", "ubiquiti", "netgear", "d-link", "tenda", "zyxel", "cisco", "linksys"), ROUTER, "media"),
    (("hikvision", "dahua", "axis communications", "uniview", "ezviz"), CAMARA, "media"),
    (("epson", "canon", "brother", "xerox", "lexmark", "ricoh", "kyocera"), IMPRESORA, "media"),
    (("apple",), APPLE, "media"),
    (("motorola", "oneplus", "oppo", "realme", "vivo mobile"), MOVIL, "media"),
    (("samsung", "xiaomi", "lg electronics", "sony"), ELECTRONICA, "baja"),
    (("huawei", "zte"), CEL_O_RED, "baja"),
    (("intel", "realtek", "dell", "lenovo", "asustek", "gigabyte", "micro-star", "liteon",
      "azurewave", "hon hai", "quanta"), PC, "baja"),
]

MOTIVOS_DESCARTE = [
    "Equipo de red o infraestructura del domicilio",
    "Dispositivo de un tercero ajeno a la orden",
    "Fuera del alcance de la orden",
]


@dataclass
class EquipoDetectado:
    ip: str
    mac: str
    fabricante: str


@dataclass
class Clasificacion:
    tipo: str
    confianza: str
    senales: list[str] = field(default_factory=list)
    puertos: list[str] = field(default_factory=list)
    metodo: str = METODO


# ── Lectura de las herramientas ─────────────────────────────────────
_ARP_RE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\s+(.*)$")
_HOST_RE = re.compile(r"^Nmap scan report for (?:\S+ \()?(\d{1,3}(?:\.\d{1,3}){3})\)?\s*$")
_PUERTO_RE = re.compile(r"^(\d+)/(tcp|udp)\s+open\s+(\S+)")
_MAC_NMAP_RE = re.compile(r"^MAC Address: ([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})", re.MULTILINE)


def parsear_arp_scan(salida: str) -> list[EquipoDetectado]:
    """Equipos de la salida de arp-scan, uno por IP, ordenados por IP."""
    equipos: dict[str, EquipoDetectado] = {}
    for linea in (salida or "").splitlines():
        m = _ARP_RE.match(linea.strip())
        if not m:
            continue
        ip, mac, fabricante = m.group(1), m.group(2).lower(), m.group(3).strip()
        fabricante = re.sub(r"\s*\(DUP: \d+\)\s*$", "", fabricante)
        equipos.setdefault(ip, EquipoDetectado(ip=ip, mac=mac, fabricante=fabricante))
    return sorted(equipos.values(), key=lambda e: ipaddress.ip_address(e.ip))


def puertos_por_host(salida_nmap: str) -> dict[str, list[tuple[int, str]]]:
    """{ip: [(puerto, servicio), ...]} a partir de la salida de nmap de toda la red."""
    resultado: dict[str, list[tuple[int, str]]] = {}
    actual: Optional[str] = None
    for linea in (salida_nmap or "").splitlines():
        m = _HOST_RE.match(linea.strip())
        if m:
            actual = m.group(1)
            resultado.setdefault(actual, [])
            continue
        p = _PUERTO_RE.match(linea.strip())
        if p and actual:
            resultado[actual].append((int(p.group(1)), p.group(3)))
    return resultado


def mac_en_salida_nmap(salida: str) -> Optional[str]:
    """La MAC que informa nmap al escanear un equipo de la misma red ('MAC Address: ...'), si la informa."""
    m = _MAC_NMAP_RE.search(salida or "")
    return m.group(1).lower() if m else None


def mac_distinta(guardada: Optional[str], vista: Optional[str]) -> bool:
    """Las dos MAC se conocen y no coinciden."""
    a = (guardada or "").replace("-", ":").lower()
    b = (vista or "").replace("-", ":").lower()
    return bool(a and b and a != b)


def es_mac_aleatoria(mac: str, fabricante: str = "") -> bool:
    """MAC administrada localmente: la usan los celulares modernos por privacidad."""
    if "locally administered" in (fabricante or "").lower():
        return True
    mac = (mac or "").replace("-", ":").lower()
    return len(mac) >= 2 and mac[1] in "26ae"


# ── Clasificacion ───────────────────────────────────────────────────
def clasificar(equipo: EquipoDetectado, puertos: list[tuple[int, str]],
               gateway: Optional[str] = None) -> Clasificacion:
    """
    Aplica todas las reglas y se queda con la de mayor confianza. A igual
    confianza manda el orden: puerta de enlace, puertos, MAC aleatoria,
    fabricante. Todas las señales encontradas quedan listadas.
    """
    candidatos: list[tuple[str, str, str]] = []  # (tipo, confianza, señal)
    numeros = {n for n, _ in puertos}

    if gateway and equipo.ip == gateway:
        candidatos.append((ROUTER, "alta", f"es la puerta de enlace de la red ({gateway})"))

    for conjunto, tipo, confianza, texto in _REGLAS_PUERTOS:
        if numeros & conjunto:
            candidatos.append((tipo, confianza, texto))

    if es_mac_aleatoria(equipo.mac, equipo.fabricante):
        candidatos.append((MOVIL, "media", "MAC aleatoria (administrada localmente), típica de celulares"))

    fab = (equipo.fabricante or "").lower()
    for palabras, tipo, confianza in _REGLAS_FABRICANTE:
        if any(p in fab for p in palabras):
            candidatos.append((tipo, confianza, f"fabricante de la placa de red: {equipo.fabricante}"))
            break

    puertos_txt = [f"{n}/{s}" for n, s in sorted(puertos)]
    if not candidatos:
        senales = [f"fabricante de la placa de red: {equipo.fabricante or 'desconocido'}"]
        senales.append("puertos clave abiertos: " + (", ".join(puertos_txt) if puertos_txt else "ninguno"))
        return Clasificacion(tipo=SIN_CLASIFICAR, confianza="baja", senales=senales, puertos=puertos_txt)

    mejor = max(enumerate(candidatos), key=lambda ic: (_ORDEN_CONFIANZA[ic[1][1]], -ic[0]))[1]
    senales = [s for _, _, s in candidatos]
    return Clasificacion(tipo=mejor[0], confianza=mejor[1], senales=senales, puertos=puertos_txt)


def a_json(equipo: EquipoDetectado, c: Clasificacion) -> str:
    return json.dumps({
        "metodo": c.metodo, "fabricante": equipo.fabricante, "tipo": c.tipo,
        "confianza": c.confianza, "senales": c.senales, "puertos": c.puertos,
    }, ensure_ascii=False, sort_keys=True)


def leer_senales(texto: Optional[str]) -> Optional[dict]:
    """Devuelve la clasificacion guardada en Dispositivo.senales, o None si es texto libre."""
    try:
        datos = json.loads(texto or "")
        return datos if isinstance(datos, dict) and "tipo" in datos else None
    except ValueError:
        return None


# ── Registro en la base y en la cadena ──────────────────────────────
def registrar_cambio_de_mac(db: Session, caso_id: int, disp: Dispositivo, mac_nueva: str, username: str,
                            origen: str, equipo: Optional[EquipoDetectado] = None,
                            c: Optional[Clasificacion] = None) -> Dispositivo:
    """
    La IP de un equipo ya registrado respondió con otra MAC: puede ser otro
    equipo (el DHCP reasignó la dirección). La decisión anterior (objetivo o
    descarte) era sobre el equipo anterior, así que vuelve a PENDIENTE y el
    operador tiene que decidir de nuevo. Queda en la cadena.
    """
    equipo = equipo or EquipoDetectado(ip=disp.identificador, mac=mac_nueva, fabricante="")
    c = c or clasificar(equipo, [], None)
    mac_anterior, estado_anterior = disp.mac, disp.estado
    disp.mac = mac_nueva
    disp.senales = a_json(equipo, c)
    disp.estado = EstadoDispositivo.PENDIENTE
    disp.motivo_descarte = None
    db.flush()
    auditoria_service.registrar_evento(
        db, caso_id=caso_id, tipo_evento=TipoEvento.DISPOSITIVO_CAMBIO_MAC,
        descripcion=(f"La IP {disp.identificador} respondió con otra MAC {origen} ({mac_anterior} -> "
                     f"{mac_nueva}): puede ser otro equipo. Estaba {estado_anterior.value.upper()}; "
                     "vuelve a pendiente y hay que decidir de nuevo."),
        actor_username=username, dispositivo_id=disp.id,
        detalle={"ip": disp.identificador, "mac_anterior": mac_anterior, "mac_nueva": mac_nueva,
                 "estado_anterior": estado_anterior.value, "origen": origen, "fabricante": equipo.fabricante,
                 "tipo": c.tipo, "confianza": c.confianza, "senales": c.senales, "metodo": c.metodo},
    )
    return disp


def registrar_inventario(db: Session, caso_id: int, orden_id: int, username: str,
                         clasificados: list[tuple[EquipoDetectado, Clasificacion]]) -> list[Dispositivo]:
    """
    Guarda cada equipo nuevo como PENDIENTE y registra un evento con su
    clasificacion. Si una IP ya registrada aparece con otra MAC, vuelve a
    PENDIENTE (registrar_cambio_de_mac). Devuelve los dispositivos que
    siguen pendientes de decision.
    """
    pendientes = []
    for equipo, c in clasificados:
        disp = db.query(Dispositivo).filter_by(orden_id=orden_id, identificador=equipo.ip).first()
        if disp is None:
            disp = Dispositivo(orden_id=orden_id, identificador=equipo.ip, mac=equipo.mac,
                               senales=a_json(equipo, c), estado=EstadoDispositivo.PENDIENTE)
            db.add(disp)
            db.flush()
            auditoria_service.registrar_evento(
                db, caso_id=caso_id, tipo_evento=TipoEvento.DISPOSITIVO_AGREGADO,
                descripcion=f"Equipo detectado {equipo.ip}: {c.tipo} (confianza {c.confianza}, {c.metodo}).",
                actor_username=username, dispositivo_id=disp.id,
                detalle={"ip": equipo.ip, "mac": equipo.mac, "fabricante": equipo.fabricante,
                         "tipo": c.tipo, "confianza": c.confianza, "senales": c.senales,
                         "puertos": c.puertos, "metodo": c.metodo},
            )
        elif mac_distinta(disp.mac, equipo.mac):
            registrar_cambio_de_mac(db, caso_id, disp, equipo.mac.lower(), username, "en una nueva detección",
                                    equipo, c)
        if disp.estado == EstadoDispositivo.PENDIENTE:
            pendientes.append(disp)
    return pendientes


def registrar_decision(db: Session, caso_id: int, disp: Dispositivo, objetivo: bool,
                       motivo: Optional[str], username: str) -> Dispositivo:
    """Decision del operador sobre un equipo pendiente. Descartar exige motivo."""
    if disp.estado != EstadoDispositivo.PENDIENTE:
        raise ValueError(f"El equipo {disp.identificador} ya tiene una decisión ({disp.estado.value}).")
    motivo = (motivo or "").strip()
    if not objetivo and len(motivo) < 5:
        raise ValueError("Descartar un equipo exige un motivo (al menos 5 caracteres).")

    disp.estado = EstadoDispositivo.OBJETIVO if objetivo else EstadoDispositivo.DESCARTADO
    disp.motivo_descarte = None if objetivo else motivo
    db.flush()

    decision = "OBJETIVO" if objetivo else "DESCARTADO"
    auditoria_service.registrar_evento(
        db, caso_id=caso_id, tipo_evento=TipoEvento.TRIAGE_DECISION,
        descripcion=f"Triage: {disp.identificador} marcado como {decision}." + ("" if objetivo else f" Motivo: {motivo}"),
        actor_username=username, dispositivo_id=disp.id,
        detalle={"ip": disp.identificador, "decision": decision, "motivo": None if objetivo else motivo},
    )
    return disp

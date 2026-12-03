"""
Sharur SAIC - app/services/tools_service.py

Ejecuta arp-scan y nmap y los registra en la cadena. La salida de cada
ejecución se guarda tal cual en evidence_storage/caso_N/ (evidencia_service):
el evento lleva su SHA-256 y el archivo, que se comprueba con sha256sum.
"""

import os
import shutil
import subprocess
import time
from dataclasses import dataclass
from typing import List, Optional
from sqlalchemy.orm import Session

from app.core.security import sha256_of_text
from app.models.auditoria import TipoEvento
from app.services import auditoria_service, evidencia_service


@dataclass
class ToolResult:
    tool: str
    command: List[str]
    status: str
    output: str
    stderr: str
    duration_seconds: float
    timeout_seconds: int
    evidence_hash: str = ""
    evidence_path: Optional[str] = None


_SBIN = "/usr/local/sbin:/usr/sbin:/sbin"


def ruta_herramienta(nombre: str) -> Optional[str]:
    """Busca el binario también en /usr/sbin: la web no corre como root y arp-scan suele estar ahí."""
    return shutil.which(nombre) or shutil.which(nombre, path=_SBIN)


def _tool_exists(tool_name: str) -> bool:
    return ruta_herramienta(tool_name) is not None


def con_permisos_de_red(nombre: str) -> bool:
    """La herramienta puede abrir sockets crudos: corre como root o tiene cap_net_raw (setcap)."""
    if os.geteuid() == 0:
        return True
    ruta = ruta_herramienta(nombre)
    getcap = ruta_herramienta("getcap")
    if not ruta or not getcap:
        return False
    try:
        salida = subprocess.run([getcap, ruta], capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return False
    return "cap_net_raw" in salida


def _run_tool(command: List[str], tool_name: str, timeout: int = 120) -> ToolResult:
    if not _tool_exists(command[0]):
        return ToolResult(
            tool=tool_name, command=command, status="not_found", 
            output="", stderr="Binario no disponible.", 
            duration_seconds=0.0, timeout_seconds=timeout
        )

    inicio = time.time()
    try:
        ejecutable = [ruta_herramienta(command[0]) or command[0], *command[1:]]
        proceso = subprocess.run(ejecutable, capture_output=True, text=True, timeout=timeout, check=False)
        duracion = time.time() - inicio
        status = "ok" if proceso.returncode == 0 else "error"
        stdout, stderr = proceso.stdout, proceso.stderr
    except subprocess.TimeoutExpired as exc:
        duracion = time.time() - inicio
        status = "timeout"
        stdout, stderr = (exc.stdout or ""), (exc.stderr or f"Timeout tras {timeout}s")
    except Exception as exc:
        duracion = time.time() - inicio
        status = "error"
        stdout, stderr = "", str(exc)

    return ToolResult(
        tool=tool_name, command=command, status=status, 
        output=stdout, stderr=stderr, duration_seconds=duracion, 
        timeout_seconds=timeout, evidence_hash=sha256_of_text(stdout + "\n" + stderr)
    )


NMAP_PROFILES = {
    "red_identificacion": ["-sV", "-p", "62078,7000,8008,8009,554,9100,631,22,80,443,445"],
    "obj_default": ["-sV", "-sC", "--top-ports", "1000", "-T4"],
}


def _ejecutar_auditada(
    db: Session, 
    caso_id: int, 
    dispositivo_id: Optional[int], 
    username: str, 
    tool_name: str, 
    command: List[str], 
    timeout: int = 120
) -> ToolResult:
    resultado = _run_tool(command, tool_name, timeout=timeout)
    detalle = {"tool": tool_name, "command": command, "status": resultado.status}

    if resultado.status != "not_found":
        # El archivo es exactamente el texto que se hashea (salida + "\n" + errores).
        ruta, hash_salida, error = evidencia_service.guardar(
            db, caso_id, tool_name, resultado.output + "\n" + resultado.stderr)
        resultado.evidence_hash, resultado.evidence_path = hash_salida, ruta
        detalle["ruta_evidencia"] = ruta
        if error:
            detalle["error_evidencia"] = error
    detalle["evidencia_hash"] = resultado.evidence_hash

    auditoria_service.registrar_evento(
        db, caso_id=caso_id, tipo_evento=TipoEvento.ACCION_AUTORIZADA,
        descripcion=f"Herramienta '{tool_name}' ejecutada (status={resultado.status}).",
        actor_username=username, dispositivo_id=dispositivo_id,
        detalle=detalle,
    )
    return resultado


def run_nmap(
    db: Session, 
    caso_id: int, 
    dispositivo_id: Optional[int], 
    username: str, 
    target, 
    profile: str = "obj_default",
    interfaz: Optional[str] = None,
    sin_descubrimiento: bool = False,
) -> ToolResult:
    """`target`: una IP/red o una lista de IPs. `interfaz`: la de la red de trabajo (-e).
    `sin_descubrimiento`: -Pn, para escanear exactamente los equipos ya detectados."""
    flags = NMAP_PROFILES.get(profile, NMAP_PROFILES["obj_default"])
    objetivos = list(target) if isinstance(target, (list, tuple)) else [target]
    # Sin root, nmap sólo usa las capacidades de red (setcap) si se le pide con --privileged.
    privilegio = ["--privileged"] if os.geteuid() != 0 and con_permisos_de_red("nmap") else []
    command = ["nmap", *privilegio, *flags, *(["-e", interfaz] if interfaz else []),
               *(["-Pn"] if sin_descubrimiento else []), *objetivos]
    timeout = 600 if "completo" in profile else 300
    return _ejecutar_auditada(db, caso_id, dispositivo_id, username, "nmap", command, timeout)


def run_arp_scan(
    db: Session, 
    caso_id: int, 
    dispositivo_id: Optional[int], 
    username: str, 
    target: str,
    interfaz: Optional[str] = None,
) -> ToolResult:
    command = ["arp-scan", *(["-I", interfaz] if interfaz else []), target]
    return _ejecutar_auditada(db, caso_id, dispositivo_id, username, "arp-scan", command, 120)

"""
Sharur SAIC - app/services/consola_service.py

Consola libre (RF-07): ejecuta un comando del operador contra el objetivo
fijado y lo registra en la cadena de auditoría.

- Rechazos (quedan en la cadena): patrones de inyección o destructivos,
  binarios de la lista negra (se compara el nombre, aunque se escriba con
  ruta: /usr/bin/mv es mv) y direcciones fuera del objetivo, incluidos los
  rangos que empiezan en la IP del objetivo (192.168.1.2/24, 192.168.1.2-254,
  192.168.1.2,3, 192.168.1.*).
- Ejecución: la salida se muestra en pantalla y se guarda tal cual en
  evidence_storage/caso_N/ (evidencia_service); el evento lleva su SHA-256
  y el archivo, así que se puede comprobar con sha256sum.

Límite: el control de objetivo mira las direcciones IPv4 escritas en el
comando. Un nombre de host, una dirección IPv6 o un intérprete (bash -c,
python3 -c) no se pueden controlar con filtros: lo que garantiza la
consola es que cada comando y su salida quedan registrados.
"""

import glob
import os
import re
import shlex
import shutil
import subprocess
import sys
import time
from contextlib import contextmanager
from dataclasses import dataclass
from typing import List, Optional

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.auditoria import TipoEvento
from app.services import auditoria_service, evidencia_service

settings = get_settings()


@dataclass
class ResultadoComandoConsola:
    ejecutado: bool
    binario: str
    argumentos: List[str]
    status: str = ""  # "ok" | "error" | "abortado" | "comando_prohibido" | "target_invalido" | "caso_cerrado"
    stdout: str = ""
    stderr: str = ""
    duracion_segundos: float = 0.0
    motivo_rechazo: Optional[str] = None
    evidencia_hash: Optional[str] = None
    ruta_evidencia: Optional[str] = None


# ── Consolas abiertas ───────────────────────────────────────────────
# La consola corre en otro proceso. Mientras está abierta deja una marca
# (logs/consolas/caso_N_PID.abierta) y la web no deja cerrar el caso: un
# comando que terminara después del cierre ya no podría entrar en la cadena.
def _carpeta_marcas() -> str:
    return os.path.join(get_settings().LOG_DIR, "consolas")


def _es_consola_viva(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    try:   # el PID pudo quedar para otro programa: se confirma que sea la consola
        with open(f"/proc/{pid}/cmdline", "rb") as fh:
            return b"sharur_consola" in fh.read()
    except OSError:
        return True


@contextmanager
def consola_en_uso(caso_id: int):
    os.makedirs(_carpeta_marcas(), exist_ok=True)
    marca = os.path.join(_carpeta_marcas(), f"caso_{int(caso_id)}_{os.getpid()}.abierta")
    with open(marca, "w", encoding="utf-8") as fh:
        fh.write(str(os.getpid()))
    try:
        yield
    finally:
        try:
            os.remove(marca)
        except OSError:
            pass


def consola_abierta(caso_id: int) -> bool:
    """¿Hay una consola libre abierta para este caso? Las marcas de consolas que ya no existen se borran."""
    abierta = False
    for marca in glob.glob(os.path.join(_carpeta_marcas(), f"caso_{int(caso_id)}_*.abierta")):
        try:
            pid = int(os.path.basename(marca).rsplit("_", 1)[1].split(".")[0])
        except ValueError:
            continue
        if _es_consola_viva(pid):
            abierta = True
        else:
            try:
                os.remove(marca)
            except OSError:
                pass
    return abierta


def _contiene_patron_prohibido(comando_str: str) -> Optional[str]:
    """Busca inyecciones de shell o comandos destructivos."""
    for patron in settings.CONSOLE_BANNED_PATTERNS:
        if re.search(patron, comando_str):
            return f"El comando contiene un patrón prohibido: {patron}"
    return None


# Una dirección o rango IPv4 escrito como lo acepta nmap: 192.168.1.2,
# 192.168.1.0/24, 192.168.1.2-254, 192.168.1.2,3,4, 192.168.1.*, 192.168.1-3.2.
_ESPECIFICACION_IPV4 = re.compile(r"(?<![\w.])[\d*][\d.,*\-/]*")
_PARTE_IPV4 = re.compile(r"[\d*,\-]+")


def direcciones_en(comando_str: str) -> list[str]:
    """Las direcciones o rangos IPv4 que aparecen en el comando, tal como están escritos."""
    encontradas = []
    for m in _ESPECIFICACION_IPV4.finditer(comando_str):
        texto = m.group(0).rstrip(".,/-")     # el punto final de una frase, la barra de una URL
        partes = texto.split("/")[0].split(".")
        if len(partes) == 4 and all(_PARTE_IPV4.fullmatch(p) for p in partes):
            encontradas.append(texto)
    return encontradas


def validar_objetivo(comando_str: str, target_ip: str) -> tuple[Optional[str], bool]:
    """
    (motivo, registrar): motivo None si el comando apunta sólo al objetivo.
    `registrar` es True cuando el comando apunta fuera del objetivo (queda en la cadena).
    """
    direcciones = direcciones_en(comando_str)
    ajenas = [d for d in direcciones if d != target_ip]
    if ajenas:
        ajena = ajenas[0]
        if any(c in ajena for c in "/,-*"):
            return (f"'{ajena}' es un rango de direcciones: incluye otros equipos. "
                    f"El comando sólo puede apuntar a {target_ip}."), True
        return f"Intento de apuntar a {ajena}. Tu objetivo es {target_ip}.", True
    if target_ip not in direcciones:
        return f"El comando debe incluir el objetivo: {target_ip}", False
    return None, False


def _rechazar(db, caso_id, username, comando_str, descripcion, motivo) -> None:
    auditoria_service.registrar_evento(
        db, caso_id=caso_id, tipo_evento=TipoEvento.ACCION_RECHAZADA_GATING,
        descripcion=descripcion, actor_username=username,
        detalle={"comando": comando_str, "motivo": motivo},
    )


def ejecutar_comando_consola(
    db: Session,
    caso_id: int,
    username: str,
    target_ip: str,
    comando_str: str,
) -> ResultadoComandoConsola:

    # 1. Inyecciones y comandos destructivos
    motivo_bloqueo = _contiene_patron_prohibido(comando_str)
    if motivo_bloqueo:
        _rechazar(db, caso_id, username, comando_str, "Consola: comando bloqueado por política.", motivo_bloqueo)
        return ResultadoComandoConsola(ejecutado=False, binario="DESCONOCIDO", argumentos=[],
                                       status="comando_prohibido", motivo_rechazo=motivo_bloqueo)

    # 2. Separar el comando sin pasar por una shell
    try:
        tokens = shlex.split(comando_str)
    except ValueError as e:
        return ResultadoComandoConsola(False, "", [], status="error", stderr=f"Error de sintaxis: {e}")
    if not tokens:
        return ResultadoComandoConsola(False, "", [], status="error", stderr="Comando vacío.")
    binario, argumentos = tokens[0], tokens[1:]
    nombre = os.path.basename(binario)

    # 3. Lista negra de binarios (por nombre: /usr/bin/mv también es mv)
    if nombre in settings.CONSOLE_BANNED_BINARIES:
        motivo = f"El binario '{nombre}' está en la lista negra."
        _rechazar(db, caso_id, username, comando_str, f"Consola: binario destructivo '{nombre}' bloqueado.", motivo)
        return ResultadoComandoConsola(ejecutado=False, binario=binario, argumentos=argumentos,
                                       status="comando_prohibido", motivo_rechazo=motivo)

    # 4. Objetivo: sólo la IP fijada, sin rangos
    motivo, registrar = validar_objetivo(comando_str, target_ip)
    if motivo:
        if registrar:
            _rechazar(db, caso_id, username, comando_str, "Consola: el comando apunta fuera del objetivo.", motivo)
        return ResultadoComandoConsola(ejecutado=False, binario=binario, argumentos=argumentos,
                                       status="target_invalido", motivo_rechazo=motivo)

    if not shutil.which(binario):
        return ResultadoComandoConsola(False, binario, argumentos, status="error",
                                       stderr=f"Binario '{binario}' no instalado.")

    # 5. Ejecución interactiva: la salida se muestra y se guarda
    print(f"\n[Ejecutando: {comando_str}]")
    print("[Presioná Ctrl+C para abortar el comando, o 'exit' si es una shell interactiva]")

    inicio = time.time()
    status = "ok"
    stdout_capturado = []
    proceso = None
    try:
        proceso = subprocess.Popen(
            [binario, *argumentos],
            stdin=sys.stdin,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,   # errores y salida juntos, en el orden en que salen
            text=True,
            bufsize=1,
        )
        while True:
            linea = proceso.stdout.readline()
            if not linea and proceso.poll() is not None:
                break
            if linea:
                print(linea, end="")
                stdout_capturado.append(linea)
        proceso.wait()
        if proceso.returncode != 0:
            status = "error"
    except KeyboardInterrupt:
        print("\n[!] Comando abortado por el operador (Ctrl+C).")
        if proceso is not None:
            try:
                proceso.terminate()
                proceso.wait(timeout=2)
            except Exception:
                proceso.kill()
        status = "abortado"
    except Exception as exc:
        status = "error"
        print(f"\n[!] Error al ejecutar: {exc}")

    duracion = time.time() - inicio
    stdout = "".join(stdout_capturado)

    # 6. Evidencia en disco (el archivo es exactamente lo que se hashea) y cadena
    ruta, evidencia_hash, error = evidencia_service.guardar(db, caso_id, f"consola_{nombre}", stdout)
    detalle = {"binario": binario, "target": target_ip, "status": status,
               "evidencia_hash": evidencia_hash, "ruta_evidencia": ruta}
    if error:
        detalle["error_evidencia"] = error
    try:
        auditoria_service.registrar_evento(
            db, caso_id=caso_id, tipo_evento=TipoEvento.ACCION_AUTORIZADA,
            descripcion=f"Consola: '{comando_str}' ejecutado (status={status}).",
            actor_username=username, detalle=detalle,
        )
    except auditoria_service.CasoCerrado:
        # Se cerró el caso mientras corría el comando: la cadena ya está
        # sellada. La salida queda en el archivo de evidencia, fuera de ella.
        status = "caso_cerrado"

    return ResultadoComandoConsola(
        ejecutado=True, binario=binario, argumentos=argumentos,
        status=status, stdout=stdout, stderr="",
        duracion_segundos=duracion, evidencia_hash=evidencia_hash, ruta_evidencia=ruta,
    )

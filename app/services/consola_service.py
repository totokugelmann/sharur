

"""
Sharur SAIC - app/services/consola_service.py

Consola manual interactiva (Modo PoC).
Guarda la evidencia física en disco y audita cada acción.
"""

import re
import shlex
import shutil
import subprocess
import time
import sys
import os
from datetime import datetime
from dataclasses import dataclass
from typing import List, Optional

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.logging import logger
from app.core.security import sha256_of_text
from app.models.auditoria import TipoEvento
from app.services import auditoria_service

settings = get_settings()

@dataclass
class ResultadoComandoConsola:
    ejecutado: bool
    binario: str
    argumentos: List[str]
    status: str = ""  # "ok" | "error" | "timeout" | "comando_prohibido" | "target_invalido"
    stdout: str = ""
    stderr: str = ""
    duracion_segundos: float = 0.0
    motivo_rechazo: Optional[str] = None
    evidencia_hash: Optional[str] = None


def _contiene_patron_prohibido(comando_str: str) -> Optional[str]:
    """Busca inyecciones de shell o comandos destructivos."""
    for patron in settings.CONSOLE_BANNED_PATTERNS:
        if re.search(patron, comando_str):
            return f"El comando contiene un patrón prohibido: {patron}"
    return None


def ejecutar_comando_consola(
    db: Session,
    caso_id: int,
    username: str,
    target_ip: str,
    comando_str: str,
) -> ResultadoComandoConsola:
    
    # 1. Validar inyecciones y comandos destructivos
    motivo_bloqueo = _contiene_patron_prohibido(comando_str)
    if motivo_bloqueo:
        auditoria_service.registrar_evento(
            db, caso_id=caso_id, tipo_evento=TipoEvento.ACCION_RECHAZADA_GATING,
            descripcion=f"Consola: comando bloqueado por política.",
            actor_username=username, detalle={"comando": comando_str, "motivo": motivo_bloqueo}
        )
        return ResultadoComandoConsola(
            ejecutado=False, binario="DESCONOCIDO", argumentos=[],
            status="comando_prohibido", motivo_rechazo=motivo_bloqueo
        )

    # 2. Parsear de forma segura
    try:
        tokens = shlex.split(comando_str)
    except ValueError as e:
        return ResultadoComandoConsola(False, "", [], status="error", stderr=f"Error de sintaxis: {e}")
        
    if not tokens:
        return ResultadoComandoConsola(False, "", [], status="error", stderr="Comando vacío.")

    binario = tokens[0]
    argumentos = tokens[1:]

    # 3. Validar lista negra de binarios
    if binario in settings.CONSOLE_BANNED_BINARIES:
        auditoria_service.registrar_evento(
            db, caso_id=caso_id, tipo_evento=TipoEvento.ACCION_RECHAZADA_GATING,
            descripcion=f"Consola: binario destructivo '{binario}' bloqueado.",
            actor_username=username, detalle={"comando": comando_str}
        )
        return ResultadoComandoConsola(
            ejecutado=False, binario=binario, argumentos=argumentos,
            status="comando_prohibido", motivo_rechazo="binario_en_lista_negra"
        )

    # 4. Validar Target
    ips_en_comando = re.findall(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b', comando_str)
    if not ips_en_comando and target_ip not in comando_str:
        return ResultadoComandoConsola(
            ejecutado=False, binario=binario, argumentos=argumentos,
            status="target_invalido", motivo_rechazo=f"El comando debe incluir el target: {target_ip}"
        )
    for ip in ips_en_comando:
        if ip != target_ip:
            auditoria_service.registrar_evento(
                db, caso_id=caso_id, tipo_evento=TipoEvento.ACCION_RECHAZADA_GATING,
                descripcion=f"Consola: intento de atacar IP no autorizada ({ip}).",
                actor_username=username, detalle={"comando": comando_str}
            )
            return ResultadoComandoConsola(
                ejecutado=False, binario=binario, argumentos=argumentos,
                status="target_invalido", motivo_rechazo=f"Intento de atacar a {ip}. Tu target es {target_ip}."
            )

    if not shutil.which(binario):
        return ResultadoComandoConsola(False, binario, argumentos, status="error", stderr=f"Binario '{binario}' no instalado.")

    # 5. Ejecución interactiva capturando salida
    print(f"\n[Ejecutando: {comando_str}]")
    print("[Presioná Ctrl+C para abortar el comando, o 'exit' si es una shell interactiva]")
    
    inicio = time.time()
    status = "ok"
    stdout_capturado = []
    
    try:
        # Usamos Popen para mantener el proceso vivo e interactivo
        proceso = subprocess.Popen(
            [binario, *argumentos],
            stdin=sys.stdin,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, # Unificamos errores en stdout para capturarlos
            text=True,
            bufsize=1 # Line buffered
        )
        
        # Leemos la salida en tiempo real y la guardamos
        while True:
            linea = proceso.stdout.readline()
            if not linea and proceso.poll() is not None:
                break
            if linea:
                print(linea, end="") # Mostramos en pantalla
                stdout_capturado.append(linea) # Guardamos en memoria
                
        proceso.wait()
        if proceso.returncode != 0:
            status = "error"
            
    except KeyboardInterrupt:
        print("\n[!] Comando abortado por el operador (Ctrl+C).")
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
    stderr = "" # Al unificar stdout y stderr, dejamos este vacío
    evidencia_hash = sha256_of_text(stdout)
    
    # --- D-06: GUARDAR EVIDENCIA FÍSICA EN DISCO ---
    dir_evidencia = os.path.join(settings.EVIDENCE_STORAGE_DIR, f"caso_{caso_id}")
    os.makedirs(dir_evidencia, exist_ok=True)
    
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    nombre_archivo = f"consola_{binario}_{timestamp}.txt"
    ruta_archivo = os.path.join(dir_evidencia, nombre_archivo)
    
    with open(ruta_archivo, "w", encoding="utf-8") as f:
        f.write(f"=== REGISTRO DE CONSOLA SHARUR ===\n")
        f.write(f"Fecha: {datetime.now().isoformat()}\n")
        f.write(f"Caso ID: {caso_id}\n")
        f.write(f"Operador: {username}\n")
        f.write(f"Target: {target_ip}\n")
        f.write(f"Comando: {comando_str}\n")
        f.write(f"Hash SHA-256 de esta salida: {evidencia_hash}\n")
        f.write("="*40 + "\n\n")
        f.write("--- SALIDA UNIFICADA (STDOUT/STDERR) ---\n")
        f.write(stdout + "\n")
    # -----------------------------------------------

    # 6. Auditoría
    auditoria_service.registrar_evento(
        db, caso_id=caso_id, tipo_evento=TipoEvento.ACCION_AUTORIZADA,
        descripcion=f"Consola: '{comando_str}' ejecutado (status={status}).",
        actor_username=username,
        detalle={
            "binario": binario, 
            "target": target_ip, 
            "status": status, 
            "evidencia_hash": evidencia_hash,
            "ruta_evidencia": ruta_archivo 
        }
    )

    return ResultadoComandoConsola(
        ejecutado=True, binario=binario, argumentos=argumentos,
        status=status, stdout=stdout, stderr=stderr, 
        duracion_segundos=duracion, evidencia_hash=evidencia_hash
    )

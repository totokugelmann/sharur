"""
Sharur SAIC - app/cli/menu_analisis.py
"""

import re
import socket
from sqlalchemy.orm import Session
from app.models.caso import Caso
from app.models.usuario import Usuario
from app.models.dispositivo import Dispositivo, EstadoDispositivo
from app.services import tools_service, gating_service, consola_service, analisis_ia_service


def _prompt(msg: str, default: str = None) -> str:
    sufijo = f" [{default}]" if default else ""
    valor = input(f"{msg}{sufijo}: ").strip()
    return valor or default or ""

def _pausar() -> None:
    input("\nPresione ENTER para continuar...")

def _get_local_ip() -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
    except Exception:
        ip = "127.0.0.1"
    finally:
        s.close()
    return ip

def _mostrar_auditoria(db: Session, caso: Caso) -> None:
    from app.models.auditoria import EventoAuditoria
    eventos = db.query(EventoAuditoria).filter(EventoAuditoria.caso_id == caso.id).order_by(EventoAuditoria.secuencia.desc()).limit(25).all()
    print("\n" + "=" * 60)
    print(f"  ÚLTIMOS 25 EVENTOS — Caso #{caso.id}")
    print("=" * 60)
    for e in eventos:
        actor = e.actor_username or "-"
        print(f"  [{e.secuencia:04d}] {e.tipo_evento.value:<22} {actor:<15} {e.descripcion[:60]}")


# ─────────────────────────────────────────────
# Detección de Red y Triage (CON IA)
# ─────────────────────────────────────────────

def _detectar_y_triage(db: Session, caso: Caso, usuario: Usuario) -> None:
    ip_local = _get_local_ip()
    target_red = f"{'.'.join(ip_local.split('.')[:3])}.0/24"
    
    print(f"\n[*] Detectando equipos en la red: {target_red}")
    print("    Esto puede tardar unos segundos...")
    
    orden = caso.ordenes[0] if caso.ordenes else None
    if not orden:
        print("[!] No hay orden cargada.")
        return

    res_arp = tools_service.run_arp_scan(db, caso.id, dispositivo_id=None, username=usuario.username, target=target_red)
    
    if res_arp.status != "ok":
        print(f"[!] Falló la detección: {res_arp.stderr}")
        return
        
    lineas = res_arp.output.splitlines()
    equipos_detectados = []
    
    for linea in lineas:
        match = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F:]{17})\s+(.+)", linea)
        if match:
            equipos_detectados.append({"ip": match.group(1), "mac": match.group(2), "vendor": match.group(3)})

    if not equipos_detectados:
        print("[i] No se detectaron equipos en la red.")
        return

    print(f"\n[+] Se detectaron {len(equipos_detectados)} equipos. Iniciando Triage...")
    print("[*] Consultando a la IA para identificar dispositivos (esto puede tardar)...")

    for eq in equipos_detectados:
        disp = db.query(Dispositivo).filter_by(orden_id=orden.id, identificador=eq["ip"]).first()
        
        if not disp:
            res_puertos = tools_service.run_nmap(db, caso.id, dispositivo_id=None, username=usuario.username, target=eq["ip"], profile="red_identificacion")
            senales_puertos = "No se detectaron puertos clave."
            if res_puertos.status == "ok":
                puertos_abiertos = [l for l in res_puertos.output.splitlines() if "open" in l.lower()]
                if puertos_abiertos:
                    senales_puertos = "\n".join(puertos_abiertos)
            
            sugerencia = analisis_ia_service.identificar_dispositivos_red(
                db, caso_id=caso.id, username=usuario.username, mac=eq["mac"], senales=senales_puertos
            )
            
            disp = Dispositivo(
                orden_id=orden.id, identificador=eq["ip"], mac=eq["mac"], 
                senales=f"Vendor: {eq['vendor']}\nPuertos:\n{senales_puertos}",
                estado=EstadoDispositivo.PENDIENTE
            )
            db.add(disp)
            db.commit()
            db.refresh(disp)
            disp._sugerencia_ia = sugerencia
        else:
            disp._sugerencia_ia = {"tipo": "Ya escaneado", "confianza": "-", "razon": "El equipo ya estaba en la base de datos."}

        if disp.estado == EstadoDispositivo.PENDIENTE:
            print(f"\nEquipo detectado: {disp.identificador}")
            print(f"├─ MAC: {disp.mac}")
            print(f"├─ Vendor: {eq['vendor']}")
            
            sug = getattr(disp, '_sugerencia_ia', {})
            if sug:
                print(f"├─ [SUGERENCIA IA] Tipo: {sug.get('tipo', 'Desc')} | Confianza: {sug.get('confianza', 'baja').upper()}")
                print(f"│  Motivo: {sug.get('razon', '')}")
            
            while True:
                accion = _prompt("  ¿Marcar como OBJETIVO (O) o DESCARTAR (D)?", default="O").upper()
                if accion in ["O", "D"]: break
                print("  [!] Opción inválida. Por favor, ingresá 'O' o 'D'.")
            
            if accion == "O":
                disp.estado = EstadoDispositivo.OBJETIVO
                print(f"  [+] {disp.identificador} marcado como OBJETIVO.")
            else:
                motivo = _prompt("  Motivo del descarte (obligatorio)")
                disp.estado = EstadoDispositivo.DESCARTADO
                disp.motivo_descarte = motivo or "Descartado por el operador."
                print(f"  [-] {disp.identificador} descartado.")
            db.commit()
        else:
            print(f"  [i] {disp.identificador} ya estaba en estado {disp.estado.value.upper()}.")


# ─────────────────────────────────────────────
# Objetivos y Consola
# ─────────────────────────────────────────────

def _menu_objetivos(db: Session, caso: Caso, usuario: Usuario) -> None:
    print("\n--- nmap · Objetivos (Puertos/Servicios) ---")
    target = _prompt("IP del objetivo")
    if not target: return
    
    autorizado, motivo = gating_service.evaluar_gating(db, caso.id, usuario, target)
    if not autorizado:
        print(f"\n[!] ACCIÓN BLOQUEADA: {motivo}")
        _pausar()
        return

    disp = db.query(Dispositivo).filter_by(identificador=target).first()

    print(f"\n[*] Ejecutando nmap contra {target}...")
    try:
        res = tools_service.run_nmap(db, caso_id=caso.id, dispositivo_id=disp.id, username=usuario.username, target=target, profile="obj_default")
        db.commit()
        print("\n" + "=" * 60)
        print(f"  RESULTADO: nmap ({res.status})")
        print("=" * 60)
        if res.status == "ok":
            print(res.output[:5000])
    except Exception as exc:
        print(f"\n[!] Error: {exc}")

def _consola_libre(db: Session, caso: Caso, usuario: Usuario) -> None:
    print("\n" + "=" * 60)
    print("  CONSOLA LIBRE (MODO PoC)")
    print("=" * 60)
    target_ip = _prompt("IP/Dominio objetivo autorizado")
    if not target_ip: return

    autorizado, motivo = gating_service.evaluar_gating(db, caso.id, usuario, target_ip)
    if not autorizado:
        print(f"\n[!] ACCIÓN BLOQUEADA: {motivo}")
        _pausar()
        return

    print(f"\n[i] Target fijado en: {target_ip}")
    while True:
        try:
            comando = input(f"\nsharur({target_ip})> ").strip()
            if not comando: continue
            if comando.lower() in ["salir", "exit", "quit"]: break

            res = consola_service.ejecutar_comando_consola(
                db, caso_id=caso.id, username=usuario.username, target_ip=target_ip, comando_str=comando
            )
            db.commit()
            if res.status in ["comando_prohibido", "target_invalido"]:
                print(f"\n[!] BLOQUEADO: {res.motivo_rechazo}")
            elif res.status == "error":
                print(f"\n[!] Error: {res.stderr}")
            else:
                print("\n" + "=" * 50)
                print(f"  SALIDA: {res.status.upper()} ({res.duration_segundos:.2f}s)")
                print("=" * 50)
                print(res.stdout or "(sin salida)")
        except KeyboardInterrupt:
            print("\n[i] (Usá 'salir' para volver)")
            continue


def menu_analisis(db: Session, caso: Caso, usuario: Usuario) -> None:
    while True:
        print("\n" + "=" * 60)
        print(f"  SHARUR — Caso #{caso.id} ({caso.numero_causa})")
        print("=" * 60)
        print("  [1] Detectar hosts y hacer Triage")
        print("  [2] Objetivos (Escaneo + IA)")
        print("  [3] Consola libre")
        print("  [4] Ver auditoría del caso")
        print("  [5] Salir (cierra el caso)")
        opcion = input("Opción: ").strip()

        if opcion == "1": _detectar_y_triage(db, caso, usuario); _pausar()
        elif opcion == "2": _menu_objetivos(db, caso, usuario); _pausar()
        elif opcion == "3": _consola_libre(db, caso, usuario)
        elif opcion == "4": _mostrar_auditoria(db, caso); _pausar()
        elif opcion == "5": return
        else: print("[!] Opción no válida.")

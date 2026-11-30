"""
Sharur SAIC - app/cli/menu_analisis.py
"""

import re
import socket
from sqlalchemy.orm import Session
from sqlalchemy.exc import SQLAlchemyError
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


def _detectar_y_triage(db: Session, caso: Caso, usuario: Usuario) -> None:
    ip_local = _get_local_ip()
    target_red = f"{'.'.join(ip_local.split('.')[:3])}.0/24"
    
    print(f"\n[*] Detectando equipos en la red: {target_red}")
    
    orden = caso.ordenes[0] if caso.ordenes else None
    if not orden:
        print("[!] No hay orden cargada.")
        return

    res_arp = tools_service.run_arp_scan(db, caso.id, dispositivo_id=None, username=usuario.username, target=target_red)
    if res_arp.status != "ok":
        print(f"[!] Falló la detección: {res_arp.stderr}")
        return

    print("[*] Ejecutando escaneo de identificación (puertos clave)...")
    res_nmap = tools_service.run_nmap(db, caso.id, dispositivo_id=None, username=usuario.username, target=target_red, profile="red_identificacion")
    
    print("[*] Consultando a la IA para clasificar dispositivos (esto puede tardar)...")
    equipos_detectados = analisis_ia_service.identificar_dispositivos_red(
        db, caso_id=caso.id, username=usuario.username, resultado_arp=res_arp, resultado_nmap=res_nmap
    )

    if not equipos_detectados:
        print("[i] No se detectaron equipos en la red.")
        return

    print(f"\n[+] Se detectaron {len(equipos_detectados)} equipos. Iniciando Triage...")

    for eq in equipos_detectados:
        disp = db.query(Dispositivo).filter_by(orden_id=orden.id, identificador=eq["ip"]).first()
        
        if not disp:
            disp = Dispositivo(
                orden_id=orden.id, identificador=eq["ip"], mac=eq["mac"], 
                senales=eq["senales"], estado=EstadoDispositivo.PENDIENTE
            )
            db.add(disp); db.commit(); db.refresh(disp)
        
        if disp.estado == EstadoDispositivo.PENDIENTE:
            print(f"\nEquipo detectado: {disp.identificador} | MAC: {disp.mac} | Vendor: {eq['vendor']}")
            sug = eq.get("sugerencia", {})
            if sug:
                print(f"├─ [IA] {sug.get('tipo', 'Desc')} (Confianza: {sug.get('confianza', 'baja').upper()})")
                # AGREGADO: Mostrar la razón
                print(f"│  Razón: {sug.get('razon', 'Sin detalles')}")
            
            while True:
                accion = input("  ¿Marcar como OBJETIVO (O) o DESCARTAR (D)? [O]: ").strip().upper() or "O"
                if accion in ["O", "D"]: 
                    break
                print("  [!] Opción inválida. Ingresá 'O' o 'D'.")
            
            if accion == "O":
                disp.estado = EstadoDispositivo.OBJETIVO
                print(f"  [+] {disp.identificador} marcado como OBJETIVO.")
            else:
                while True:
                    motivo = _prompt("  Motivo del descarte (obligatorio)")
                    if motivo:
                        break
                    print("  [!] El motivo es obligatorio para descartar.")
                disp.estado = EstadoDispositivo.DESCARTADO
                disp.motivo_descarte = motivo
                print(f"  [-] {disp.identificador} descartado.")
            db.commit()
        else:
            print(f"  [i] {disp.identificador} ya estaba en estado {disp.estado.value.upper()}.")


def _menu_objetivos(db: Session, caso: Caso, usuario: Usuario) -> None:
    print("\n--- nmap · Objetivos (Puertos/Servicios) ---")
    target = _prompt("IP del objetivo")
    if not target: return
    
    autorizado, motivo = gating_service.evaluar_gating(db, caso.id, usuario, target)
    if not autorizado:
        print(f"\n[!] ACCIÓN BLOQUEADA: {motivo}")
        _pausar()
        return

    orden = caso.ordenes[0] if caso.ordenes else None
    disp = None
    if orden:
        disp = db.query(Dispositivo).filter_by(orden_id=orden.id, identificador=target).first()
        
    if not disp:
        print(f"\n[!] Error: El dispositivo {target} no existe en la orden de este caso.")
        _pausar()
        return

    print(f"\n[*] Ejecutando nmap contra {target}...")
    try:
        res = tools_service.run_nmap(db, caso_id=caso.id, dispositivo_id=disp.id, username=usuario.username, target=target, profile="obj_default")
        db.commit()
        print("\n" + "=" * 60)
        print(f"  RESULTADO: nmap ({res.status})")
        print("=" * 60)
        if res.status == "ok":
            print(res.output[:5000])
            
            print("\n[*] Analizando resultados con IA y NVD...")
            try:
                hallazgos = analisis_ia_service.analizar_evidencia(
                    db, caso_id=caso.id, username=usuario.username, 
                    herramienta="nmap", resultado_tool=res, dispositivo_id=disp.id
                )
                db.commit()
                
                if hallazgos:
                    print("\n" + "═" * 60)
                    print(f"  HALLAZGOS REGISTRADOS ({len(hallazgos)})")
                    print("═" * 60)
                    
                    for i, h in enumerate(hallazgos, 1):
                        icono = "✓" if h.confianza.value == "confirmada" else ("~" if h.confianza.value == "probable" else "X")
                        print(f"\nHALLAZGO {i} | {icono} CONFIANZA: {h.confianza.value.upper()}")
                        print(f"├─ TÍTULO: {h.titulo}")
                        print(f"├─ SEVERIDAD: {h.severidad.value.upper()}")
                        if h.cve_id:
                            nvd_info = f" [Validado NVD - CVSS: {h.nvd_score}]" if h.nvd_verificado else " [No verificado]"
                            print(f"├─ CVE: {h.cve_id}{nvd_info}")
                        print(f"├─ CITA DE EVIDENCIA: \"{h.cita_evidencia[:100]}...\"")
                        print("─" * 60)
                else:
                    print("\n[i] No se registraron hallazgos para este escaneo.")
            except SQLAlchemyError as e:
                db.rollback()
                print(f"\n[!] Error en la base de datos al guardar hallazgos: {e}")
            except Exception as e:
                db.rollback()
                print(f"\n[!] Error inesperado en el análisis: {e}")
            
    except Exception as exc:
        db.rollback()
        print(f"\n[!] Error al ejecutar nmap: {exc}")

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
                print(f"  Comando finalizado: {res.status.upper()} ({res.duracion_segundos:.2f}s)")
                print("=" * 50)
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

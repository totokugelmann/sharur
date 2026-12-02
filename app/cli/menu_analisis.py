"""
Sharur SAIC - app/cli/menu_analisis.py
"""

import socket
from sqlalchemy.orm import Session
from sqlalchemy.exc import SQLAlchemyError
from app.models.caso import Caso
from app.models.usuario import Usuario
from app.models.dispositivo import Dispositivo
from app.services import tools_service, gating_service, consola_service, analisis_ia_service, triage_service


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


def _elegir_objetivos(cantidad: int) -> set[int]:
    """Numeros (1..cantidad) de los equipos que el operador marca como objetivo."""
    while True:
        texto = input("\nNúmeros de los equipos OBJETIVO, separados por coma (ENTER = ninguno): ").strip()
        if not texto:
            return set()
        try:
            elegidos = {int(t) for t in texto.replace(" ", "").split(",") if t}
        except ValueError:
            print("  [!] Escribí sólo números separados por coma, por ejemplo: 3,5")
            continue
        fuera = [n for n in elegidos if n < 1 or n > cantidad]
        if fuera:
            print(f"  [!] Fuera de rango: {fuera}. Los números van de 1 a {cantidad}.")
            continue
        return elegidos


def _elegir_motivo(disp: Dispositivo, tipo: str, anterior: str | None) -> str:
    """Motivo de descarte: de la lista, repetir el anterior u otro escrito."""
    motivos = triage_service.MOTIVOS_DESCARTE
    print(f"\n  Motivo para descartar {disp.identificador} ({tipo}):")
    for i, m in enumerate(motivos, 1):
        print(f"    [{i}] {m}")
    print(f"    [{len(motivos) + 1}] Otro (escribirlo)")
    if anterior:
        print(f"    [R] Repetir: {anterior}")
    while True:
        op = input("  Opción: ").strip().upper()
        if op == "R" and anterior:
            return anterior
        if op.isdigit() and 1 <= int(op) <= len(motivos):
            return motivos[int(op) - 1]
        if op == str(len(motivos) + 1):
            texto = input("  Motivo: ").strip()
            if len(texto) >= 5:
                return texto
            print("  [!] El motivo tiene que tener al menos 5 caracteres.")
            continue
        print("  [!] Opción inválida.")


def _detectar_y_triage(db: Session, caso: Caso, usuario: Usuario) -> None:
    orden = caso.ordenes[0] if caso.ordenes else None
    if not orden:
        print("[!] No hay orden cargada.")
        return

    ip_local = _get_local_ip()
    target_red = f"{'.'.join(ip_local.split('.')[:3])}.0/24"
    gateway = triage_service.gateway_por_defecto()
    print(f"\n[*] Detectando equipos en la red: {target_red}")
    print(f"    IP de esta estación: {ip_local}   ·   Puerta de enlace: {gateway or 'no detectada'}")

    res_arp = tools_service.run_arp_scan(db, caso.id, dispositivo_id=None, username=usuario.username, target=target_red)
    if res_arp.status != "ok":
        db.commit()
        print(f"[!] Falló la detección: {res_arp.stderr}")
        return

    print("[*] Escaneo de identificación (puertos clave)...")
    res_nmap = tools_service.run_nmap(db, caso.id, dispositivo_id=None, username=usuario.username,
                                      target=target_red, profile="red_identificacion")
    puertos = triage_service.puertos_por_host(res_nmap.output if res_nmap.status == "ok" else "")
    if res_nmap.status != "ok":
        print(f"[!] El escaneo de puertos falló ({res_nmap.status}); se clasifica sólo con MAC y fabricante.")

    equipos = triage_service.parsear_arp_scan(res_arp.output)
    if not equipos:
        db.commit()
        print("[i] No se detectaron equipos en la red.")
        return

    clasificados = [(eq, triage_service.clasificar(eq, puertos.get(eq.ip, []), gateway)) for eq in equipos]
    pendientes = triage_service.registrar_inventario(db, caso.id, orden.id, usuario.username, clasificados)
    db.commit()

    por_ip = {eq.ip: (eq, c) for eq, c in clasificados}
    print(f"\n[+] {len(equipos)} equipos detectados ({triage_service.METODO}).")
    if not pendientes:
        print("[i] Todos los equipos detectados ya tienen una decisión de triage.")
        return

    print("\n" + "=" * 100)
    print(f"  {'#':>2}  {'IP':<15} {'MAC':<17}  {'Clasificación':<40} {'Confianza':<9}")
    print("=" * 100)
    for n, disp in enumerate(pendientes, 1):
        eq, c = por_ip.get(disp.identificador, (None, None))
        datos = triage_service.leer_senales(disp.senales) or {}
        tipo = c.tipo if c else datos.get("tipo", "-")
        confianza = c.confianza if c else datos.get("confianza", "-")
        senales = c.senales if c else datos.get("senales", [])
        print(f"  {n:>2}  {disp.identificador:<15} {disp.mac or '-':<17}  {tipo:<40} {confianza.upper():<9}")
        for s in senales:
            print(f"      · {s}")
    print("=" * 100)
    print("  La clasificación es orientativa: la decisión de cada equipo es del operador y queda registrada.")

    objetivos = _elegir_objetivos(len(pendientes))
    decisiones = []
    motivo_anterior = None
    for n, disp in enumerate(pendientes, 1):
        if n in objetivos:
            decisiones.append((disp, True, None))
        else:
            datos = triage_service.leer_senales(disp.senales) or {}
            motivo_anterior = _elegir_motivo(disp, datos.get("tipo", "-"), motivo_anterior)
            decisiones.append((disp, False, motivo_anterior))

    print("\n--- Resumen del triage ---")
    for disp, es_objetivo, motivo in decisiones:
        print(f"  {disp.identificador:<15} {'OBJETIVO' if es_objetivo else 'DESCARTADO — ' + motivo}")
    if input("\n¿Confirmar estas decisiones? (s/n): ").strip().lower() != "s":
        print("[i] No se registró ninguna decisión. Los equipos siguen pendientes.")
        return

    for disp, es_objetivo, motivo in decisiones:
        triage_service.registrar_decision(db, caso.id, disp, es_objetivo, motivo, usuario.username)
    db.commit()
    print(f"[+] Triage registrado: {len(objetivos)} objetivo(s), {len(decisiones) - len(objetivos)} descartado(s).")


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

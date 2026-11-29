"""
Sharur SAIC - app/cli/menu_analisis.py
"""
import socket
from sqlalchemy.orm import Session
from sqlalchemy.exc import SQLAlchemyError

from app.models.caso import Caso
from app.models.usuario import Usuario
from app.services import tools_service, gating_service, consola_service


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
    eventos = (
        db.query(EventoAuditoria)
        .filter(EventoAuditoria.caso_id == caso.id)
        .order_by(EventoAuditoria.secuencia.desc())
        .limit(25)
        .all()
    )
    print("\n" + "=" * 60)
    print(f"  ÚLTIMOS 25 EVENTOS DE AUDITORÍA — Caso #{caso.id}")
    print("=" * 60)
    if not eventos:
        print("  (sin eventos)")
        return
    for e in eventos:
        actor = e.actor_username or "-"
        print(f"  [{e.secuencia:04d}] {e.tipo_evento.value:<22} {actor:<15} {e.descripcion[:60]}")

def _menu_objetivos(db: Session, caso: Caso, usuario: Usuario) -> None:
    print("\n--- nmap · Objetivos (Puertos/Servicios) ---")
    target = _prompt("IP o dominio del objetivo")
    if not target: return
    
    # Gating antes de escanear
    autorizado, motivo = gating_service.evaluar_gating(db, caso.id, usuario, target)
    if not autorizado:
        print(f"\n[!] ACCIÓN BLOQUEADA: {motivo}")
        _pausar()
        return

    print("Perfiles: [1] default | [2] rapido | [3] completo")
    perfil = _prompt("Perfil", default="1")
    
    print(f"\n[*] Ejecutando nmap contra {target}...")
    try:
        res = tools_service.run_nmap(db, caso_id=caso.id, username=usuario.username, target=target, profile=f"obj_{perfil}")
        db.commit()
        print("\n" + "=" * 60)
        print(f"  RESULTADO: nmap ({res.status})")
        print("=" * 60)
        if res.status == "ok":
            print(res.output[:5000] if len(res.output) > 5000 else res.output)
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
                db, caso_id=caso.id, username=usuario.username,
                target_ip=target_ip, comando_str=comando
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
                if res.stderr: print(f"\n[!] stderr: {res.stderr[:500]}")
                print(f"\n[i] Hash evidencia: {res.evidencia_hash[:16]}...")
        except KeyboardInterrupt:
            print("\n[i] (Usá 'salir' para volver)")
            continue

def menu_analisis(db: Session, caso: Caso, usuario: Usuario) -> None:
    while True:
        print("\n" + "=" * 60)
        print(f"  SHARUR — Caso #{caso.id} ({caso.numero_causa})")
        print("=" * 60)
        print("  [1] Detectar hosts en Red Local")
        print("  [2] Objetivos (Escaneo + IA)")
        print("  [3] Consola libre")
        print("  [4] Ver auditoría del caso")
        print("  [5] Exportar informe del caso")
        print("  [6] Salir (cierra el caso)")
        opcion = input("Opción: ").strip()

        if opcion == "1": pass # (Aquí irá el Triage)
        elif opcion == "2": _menu_objetivos(db, caso, usuario); _pausar()
        elif opcion == "3": _consola_libre(db, caso, usuario)
        elif opcion == "4": _mostrar_auditoria(db, caso); _pausar()
        elif opcion == "6": return
        else: print("[!] Opción no válida.")

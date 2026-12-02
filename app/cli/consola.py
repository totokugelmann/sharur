"""
Sharur SAIC - app/cli/consola.py

Consola libre (RF-07). La abre la web en una terminal de la notebook:

    python sharur_consola.py --caso 5 --usuario op1

Pide la contraseña (la terminal no comparte la sesión del navegador),
comprueba que el usuario sea el operador asignado y que el caso siga
abierto, pasa el gating sobre el objetivo y ejecuta los comandos con las
reglas de consola_service: cada comando, su salida (con hash y archivo de
evidencia) y cada rechazo quedan en la cadena de auditoría.
"""
import argparse
import getpass
import sys

from sqlalchemy.orm import Session

from app.models.caso import Caso, EstadoCaso
from app.models.usuario import CasoOperador, RolUsuario
from app.services import consola_service, gating_service, usuario_service

INTENTOS = 3


def _esperar_y_salir(codigo: int) -> int:
    try:
        input("\nPresioná Enter para cerrar esta ventana.")
    except EOFError:
        pass
    return codigo


def autenticar_operador(db: Session, caso_id: int, nombre: str, pedir_clave=getpass.getpass):
    """Devuelve (usuario, caso) o (None, motivo)."""
    caso = db.get(Caso, caso_id)
    if caso is None or not caso.activo:
        return None, "El caso no existe."
    if caso.estado != EstadoCaso.ABIERTO:
        return None, "El caso está cerrado: ya no se puede operar."
    for intento in range(INTENTOS):
        usuario = usuario_service.autenticar(db, nombre, pedir_clave(f"Contraseña de {nombre}: "))
        if usuario is not None:
            break
        print(f"[!] Contraseña incorrecta. Intentos restantes: {INTENTOS - intento - 1}")
    else:
        return None, "No se pudo verificar la contraseña."
    if usuario.rol != RolUsuario.OPERADOR:
        return None, "La consola libre es sólo para el operador del caso."
    if db.query(CasoOperador).filter_by(caso_id=caso.id, usuario_id=usuario.id).first() is None:
        return None, "No sos el operador asignado a este caso."
    return usuario, caso


def bucle(db: Session, caso: Caso, usuario, entrada=input) -> None:
    while True:
        target = entrada("\nIP del objetivo (un equipo marcado como OBJETIVO en el triage; 'salir' para terminar): ").strip()
        if target.lower() in ("salir", "exit", "quit", ""):
            return
        autorizado, motivo = gating_service.evaluar_gating(db, caso.id, usuario, target)
        db.commit()
        if autorizado:
            break
        print(f"[!] ACCIÓN BLOQUEADA: {motivo}")

    print(f"\n[i] Objetivo fijado: {target}. Cada comando tiene que incluirlo. 'salir' para terminar.")
    while True:
        try:
            comando = entrada(f"\nsharur({target})> ").strip()
        except KeyboardInterrupt:
            print("\n[i] Usá 'salir' para terminar.")
            continue
        if not comando:
            continue
        if comando.lower() in ("salir", "exit", "quit"):
            return
        db.refresh(caso)
        if caso.estado != EstadoCaso.ABIERTO:
            print("[!] El caso se cerró: la consola termina.")
            return
        res = consola_service.ejecutar_comando_consola(
            db, caso_id=caso.id, username=usuario.username, target_ip=target, comando_str=comando)
        db.commit()
        if res.status in ("comando_prohibido", "target_invalido"):
            print(f"\n[!] BLOQUEADO: {res.motivo_rechazo}")
        elif res.status == "error" and not res.ejecutado:
            print(f"\n[!] Error: {res.stderr}")
        else:
            print(f"\n[i] Comando terminado: {res.status} ({res.duracion_segundos:.1f} s) · "
                  f"SHA-256 de la salida: {res.evidencia_hash}")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Consola libre de Sharur para un caso.")
    parser.add_argument("--caso", type=int, required=True)
    parser.add_argument("--usuario", required=True)
    args = parser.parse_args(argv)

    from app.models.base import SessionLocal
    import app.models  # noqa: F401

    print("=" * 60)
    print(f"  SHARUR · CONSOLA LIBRE · caso #{args.caso}")
    print("=" * 60)
    db = SessionLocal()
    try:
        usuario, caso = autenticar_operador(db, args.caso, args.usuario)
        if usuario is None:
            print(f"[!] {caso}")
            return _esperar_y_salir(1)
        print(f"[+] {usuario.username}, operador del caso {caso.numero_causa}.")
        bucle(db, caso, usuario)
        print("\n[i] Consola cerrada.")
        return _esperar_y_salir(0)
    except KeyboardInterrupt:
        print("\n[i] Consola cerrada.")
        return 0
    except Exception as exc:  # la terminal se cerraría sin mostrar nada
        print(f"\n[!] Error: {exc}")
        return _esperar_y_salir(1)
    finally:
        db.close()


if __name__ == "__main__":
    sys.exit(main())

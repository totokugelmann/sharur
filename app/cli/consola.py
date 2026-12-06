"""
Sharur SAIC - app/cli/consola.py

Consola libre (RF-07). La abre la web en una terminal de la notebook:

    python sharur_consola.py --caso 5 --usuario op1

Pide la contraseña (la terminal no comparte la sesión del navegador),
comprueba que el usuario sea el operador asignado y que el caso siga
abierto, y toma el objetivo de los definidos en el triage (si hay uno, lo
fija solo; si hay varios, se elige por número; 'cambiar' elige otro).
El objetivo pasa por el gating y los comandos siguen las reglas de
consola_service: cada comando, su salida (con hash y archivo de
evidencia) y cada rechazo quedan en la cadena de auditoría.

Mientras está abierta, la web no deja cerrar el caso. Si igual se cerrara
(por ejemplo, con la marca borrada a mano), la consola termina: la cadena
de un caso cerrado está sellada y no admite más eventos.
"""
import argparse
import getpass
import signal
import sys
from typing import Optional

from sqlalchemy.orm import Session

from app.models.caso import Caso, EstadoCaso
from app.models.dispositivo import Dispositivo, EstadoDispositivo
from app.models.usuario import CasoOperador, RolUsuario
from app.services import auditoria_service, consola_service, gating_service, triage_service, usuario_service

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


def objetivos_del_caso(caso: Caso) -> list[Dispositivo]:
    """Los equipos marcados como OBJETIVO en el triage, ordenados por IP."""
    orden = caso.ordenes[0] if caso.ordenes else None
    objetivos = [d for d in (orden.dispositivos if orden else []) if d.estado == EstadoDispositivo.OBJETIVO]

    def clave(d):
        try:
            return tuple(int(p) for p in d.identificador.split("."))
        except ValueError:
            return (999, d.identificador)
    return sorted(objetivos, key=clave)


def _descripcion(d: Dispositivo) -> str:
    datos = triage_service.leer_senales(d.senales) or {}
    return f"{d.identificador}  ·  {datos.get('tipo', 'sin clasificar')}  ·  {d.mac or 'sin MAC'}"


def elegir_objetivo(db: Session, caso: Caso, usuario, entrada=input) -> Optional[str]:
    """
    Toma los objetivos definidos en el triage: si hay uno, lo fija solo; si hay
    varios, se elige por número. El elegido pasa por el gating (queda en la cadena).
    Con el caso cerrado levanta CasoCerrado: la consola termina.
    """
    db.refresh(caso)
    if caso.estado != EstadoCaso.ABIERTO:
        raise auditoria_service.CasoCerrado(caso.id)
    objetivos = objetivos_del_caso(caso)
    if not objetivos:
        print("[!] No hay equipos marcados como OBJETIVO. Hacé el triage en la web y volvé a abrir la consola.")
        return None
    if len(objetivos) == 1:
        elegido = objetivos[0]
        print(f"[i] Objetivo del triage: {_descripcion(elegido)}")
    else:
        print("\nObjetivos definidos en el triage:")
        for n, d in enumerate(objetivos, 1):
            print(f"  [{n}] {_descripcion(d)}")
        while True:
            try:
                valor = entrada(f"Elegí el objetivo [1-{len(objetivos)}] (Enter = 1, 'salir' para terminar): ").strip()
            except EOFError:   # Ctrl+D: como 'salir'
                print()
                return None
            if valor.lower() in ("salir", "exit", "quit"):
                return None
            if valor == "":
                valor = "1"
            if valor.isdigit() and 1 <= int(valor) <= len(objetivos):
                elegido = objetivos[int(valor) - 1]
                break
            print(f"[!] Escribí un número del 1 al {len(objetivos)}.")

    autorizado, motivo = gating_service.evaluar_gating(db, caso.id, usuario, elegido.identificador)
    db.commit()
    if not autorizado:
        print(f"[!] ACCIÓN BLOQUEADA: {motivo}")
        return None
    return elegido.identificador


def bucle(db: Session, caso: Caso, usuario, entrada=input) -> None:
    try:
        _bucle(db, caso, usuario, entrada)
    except auditoria_service.CasoCerrado:
        db.rollback()
        print("\n[!] El caso se cerró: su cadena está sellada y la consola termina.")


def _bucle(db: Session, caso: Caso, usuario, entrada) -> None:
    target = elegir_objetivo(db, caso, usuario, entrada)
    if target is None:
        return
    print(f"\n[i] Objetivo fijado: {target}. Cada comando tiene que incluir esa IP.")
    print("    'cambiar' para elegir otro objetivo, 'salir' para terminar.")
    while True:
        try:
            comando = entrada(f"\nkestrel({target})> ").strip()
        except KeyboardInterrupt:
            print("\n[i] Usá 'salir' para terminar.")
            continue
        except EOFError:   # Ctrl+D: como 'salir'
            print()
            return
        if not comando:
            continue
        if comando.lower() in ("salir", "exit", "quit"):
            return
        if comando.lower() in ("cambiar", "objetivo", "objetivos"):
            nuevo = elegir_objetivo(db, caso, usuario, entrada)
            if nuevo is not None:
                target = nuevo
                print(f"[i] Objetivo fijado: {target}.")
            continue
        db.refresh(caso)
        if caso.estado != EstadoCaso.ABIERTO:
            raise auditoria_service.CasoCerrado(caso.id)
        res = consola_service.ejecutar_comando_consola(
            db, caso_id=caso.id, username=usuario.username, target_ip=target, comando_str=comando)
        db.commit()
        if res.status == "caso_cerrado":
            print(f"\n[!] El caso se cerró mientras corría el comando. La salida quedó en "
                  f"{res.ruta_evidencia or '(no se pudo guardar)'} (SHA-256 {res.evidencia_hash}), "
                  "pero ya no entra en la cadena: el caso está sellado. La consola termina.")
            return
        if res.status in ("comando_prohibido", "target_invalido"):
            print(f"\n[!] BLOQUEADO: {res.motivo_rechazo}")
        elif res.status == "error" and not res.ejecutado:
            print(f"\n[!] Error: {res.stderr}")
        else:
            print(f"\n[i] Comando terminado: {res.status} ({res.duracion_segundos:.1f} s) · "
                  f"SHA-256 de la salida: {res.evidencia_hash}")
            print(f"    Evidencia: {res.ruta_evidencia}" if res.ruta_evidencia else
                  "    [!] No se pudo guardar el archivo de evidencia: el comando y su hash quedaron en la cadena.")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Consola libre de Kestrel para un caso.")
    parser.add_argument("--caso", type=int, required=True)
    parser.add_argument("--usuario", required=True)
    args = parser.parse_args(argv)

    from app.models.base import SessionLocal
    import app.models  # noqa: F401

    # Cerrar la ventana de la terminal manda SIGHUP: así igual se borra la marca de consola abierta.
    signal.signal(signal.SIGHUP, lambda *_: sys.exit(0))
    print("=" * 60)
    print(f"  KESTREL · CONSOLA LIBRE · caso #{args.caso}")
    print("=" * 60)
    db = SessionLocal()
    try:
        usuario, caso = autenticar_operador(db, args.caso, args.usuario)
        if usuario is None:
            print(f"[!] {caso}")
            return _esperar_y_salir(1)
        print(f"[+] {usuario.username}, operador del caso {caso.numero_causa}.")
        with consola_service.consola_en_uso(caso.id):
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

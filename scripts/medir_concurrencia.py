"""
Sharur SAIC - scripts/medir_concurrencia.py

Mide qué pasa cuando varios escritores registran eventos en el MISMO
caso a la vez (varias PCs contra el servidor, o varios hilos).

Escenario (el mismo de la medición del 15/11): 1 escritor y 10
escritores simultáneos, 25 eventos cada uno. Para cada corrida informa
los eventos esperados y guardados, secuencias duplicadas, errores y si
la cadena quedó íntegra.

Uso (desde la raíz del repo, contra una base de PRUEBA):
    python scripts/medir_concurrencia.py
    python scripts/medir_concurrencia.py --escritores 1 10 20 --eventos 25

Cada corrida crea un caso "MEDICION-..." y al final lo da de baja
(activo = False) para que no aparezca en los listados.

Nota: la medición del 15/11 compartía el objeto del caso entre los
hilos; al expirar tras el commit, varios hilos lo recargaban a la vez
con la misma sesión y SQLAlchemy los rechazaba ("This session is
provisioning a new connection"). Aquí cada hilo usa sólo el ID.
"""
import argparse
import json
import os
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import app.models  # noqa: E402,F401
from sqlalchemy.orm import sessionmaker  # noqa: E402

from app.models.auditoria import EventoAuditoria, TipoEvento  # noqa: E402
from app.models.base import engine  # noqa: E402
from app.models.caso import Caso  # noqa: E402
from app.services import auditoria_service, caso_service  # noqa: E402

Sesion = sessionmaker(bind=engine)


def corrida(escritores: int, por_escritor: int) -> dict:
    db = Sesion()
    marca = time.time_ns()
    caso = caso_service.crear_caso(db, {
        "numero_causa": f"MEDICION-{escritores}-{marca}", "numero_oficio": f"MEDICION-{escritores}-{marca}",
        "caratula": "Medición de concurrencia", "juzgado_interviniente": "",
        "fiscalia_interviniente": None, "descripcion": None,
    }, creado_por="medicion")
    db.commit()
    caso_id = caso.id   # sólo el ID cruza a los hilos

    errores: list[str] = []

    def escribir(k: int) -> None:
        s = Sesion()
        for i in range(por_escritor):
            try:
                auditoria_service.registrar_evento(
                    s, caso_id, TipoEvento.ACCION_AUTORIZADA, f"medicion escritor {k} evento {i}",
                    actor_username=f"escritor{k}")
                s.commit()
            except Exception as exc:  # se cuenta y se sigue, como haría otra PC
                errores.append(type(exc).__name__)
                s.rollback()
        s.close()

    hilos = [threading.Thread(target=escribir, args=(k,)) for k in range(escritores)]
    inicio = time.perf_counter()
    for h in hilos:
        h.start()
    for h in hilos:
        h.join()
    segundos = time.perf_counter() - inicio

    secuencias = [s for (s,) in db.query(EventoAuditoria.secuencia).filter_by(caso_id=caso_id)]
    verificacion = auditoria_service.verificar_cadena(db, caso_id)
    db.query(Caso).filter_by(id=caso_id).update({"activo": False})
    db.commit()
    db.close()
    return {
        "escritores": escritores,
        "eventos_esperados": 1 + escritores * por_escritor,   # CASO_CREADO + los de los escritores
        "eventos": len(secuencias),
        "duplicadas": len(secuencias) - len(set(secuencias)),
        "errores": len(errores),
        "tipos_de_error": sorted(set(errores)),
        "integra": verificacion["integra"],
        "segundos": round(segundos, 2),
    }


def main() -> None:
    p = argparse.ArgumentParser(description="Medición de concurrencia sobre un mismo caso.")
    p.add_argument("--escritores", type=int, nargs="+", default=[1, 10])
    p.add_argument("--eventos", type=int, default=25, help="eventos por escritor")
    a = p.parse_args()
    print(json.dumps([corrida(n, a.eventos) for n in a.escritores], ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()

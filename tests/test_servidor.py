"""
Varias PCs contra un mismo servidor: bloqueo por caso, hora del servidor
y hash final independiente de la zona horaria.

Las pruebas marcadas con `pg` necesitan PostgreSQL real y sólo corren si
existe la variable SHARUR_TEST_PG_URL, por ejemplo:

    SHARUR_TEST_PG_URL=postgresql+psycopg2://sharur_user:...@servidor:5432/sharur_db pytest tests/test_servidor.py

Trabajan en un esquema temporal que se borra al terminar: no tocan los
casos de la base.
"""
import os
import threading
import uuid
from datetime import date, datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

import app.models  # noqa: F401
from app.core import reloj
from app.models.auditoria import EventoAuditoria, TipoEvento
from app.models.base import Base
from app.models.caso import Caso
from app.services import auditoria_service, caso_service

PG_URL = os.environ.get("SHARUR_TEST_PG_URL")
pg = pytest.mark.skipif(not PG_URL, reason="sin SHARUR_TEST_PG_URL (PostgreSQL real)")


def _datos_caso(sufijo):
    return {"numero_causa": f"EXP-{sufijo}", "numero_oficio": f"OF-{sufijo}", "caratula": "",
            "juzgado_interviniente": "", "fiscalia_interviniente": None, "descripcion": None}


# ── Sin servidor (corren siempre, también en CI) ────────────────────
@pytest.fixture
def sqlite():
    eng = create_engine("sqlite://")
    Base.metadata.create_all(eng)
    s = sessionmaker(bind=eng)()
    yield s
    s.close()


def test_hash_final_no_depende_de_la_zona_horaria_de_lectura(sqlite):
    """PostgreSQL devuelve cerrado_en en la zona de la sesión (-03:00 en Argentina): el hash no puede cambiar."""
    caso = caso_service.crear_caso(sqlite, _datos_caso("TZ"), creado_por="secre")
    cierre = datetime(2026, 12, 2, 19, 40, 13, 994906, tzinfo=timezone.utc)
    caso.cerrado_en = cierre
    en_utc = caso_service._generar_reporte_final_hash(sqlite, caso)
    caso.cerrado_en = cierre.astimezone(timezone(timedelta(hours=-3)))
    assert caso_service._generar_reporte_final_hash(sqlite, caso) == en_utc
    caso.cerrado_en = cierre.replace(tzinfo=None)   # SQLite lo devuelve sin zona
    assert caso_service._generar_reporte_final_hash(sqlite, caso) == en_utc


def test_hash_final_se_recalcula_igual_despues_de_cerrar(sqlite):
    caso = caso_service.crear_caso(sqlite, _datos_caso("CIERRE"), creado_por="secre")
    caso_service.cerrar_caso(sqlite, caso, "fin de la medida", "op")
    sqlite.commit()
    guardado = caso.hash_reporte_final
    sqlite.expire_all()
    assert caso_service._generar_reporte_final_hash(sqlite, sqlite.get(Caso, caso.id)) == guardado


def test_reloj_sin_postgres_usa_el_reloj_local(sqlite):
    assert reloj.hoy(sqlite) == date.today()
    ahora = reloj.ahora_utc(sqlite)
    assert ahora.tzinfo is not None and ahora.utcoffset() == timedelta(0)


def test_cada_evento_queda_con_hora_en_utc(sqlite):
    caso = caso_service.crear_caso(sqlite, _datos_caso("UTC"), creado_por="secre")
    sqlite.commit()
    evento = sqlite.query(EventoAuditoria).filter_by(caso_id=caso.id).one()
    assert evento.timestamp_iso.endswith("+00:00")


# ── Con PostgreSQL real ─────────────────────────────────────────────
@pytest.fixture
def postgres():
    """Esquema temporal con las tablas de Sharur; la sesión usa hora argentina, como un servidor instalado acá."""
    esquema = f"prueba_{uuid.uuid4().hex[:10]}"
    admin = create_engine(PG_URL)
    with admin.begin() as c:
        c.execute(text(f'CREATE SCHEMA "{esquema}"'))
    eng = create_engine(PG_URL, pool_size=12, connect_args={
        "options": f"-c search_path={esquema} -c timezone=America/Argentina/Buenos_Aires"})
    Base.metadata.create_all(eng)
    fabrica, abiertas = sessionmaker(bind=eng), []

    def nueva_sesion():
        s = fabrica()
        abiertas.append(s)
        return s

    yield nueva_sesion
    # Aunque una prueba falle a mitad de camino, se cierran sus sesiones: si quedara
    # una transacción abierta, el DROP SCHEMA esperaría su bloqueo para siempre.
    for s in abiertas:
        s.close()
    eng.dispose()
    with admin.begin() as c:
        c.execute(text("SET lock_timeout = '10s'"))
        c.execute(text(f'DROP SCHEMA "{esquema}" CASCADE'))
    admin.dispose()


@pg
def test_pg_escritores_simultaneos_no_pierden_eventos(postgres):
    db = postgres()
    caso_id = caso_service.crear_caso(db, _datos_caso("CONC"), creado_por="secre").id
    db.commit()
    errores = []

    def escribir(k):
        s = postgres()
        for i in range(10):
            try:
                auditoria_service.registrar_evento(s, caso_id, TipoEvento.ACCION_AUTORIZADA, f"{k}-{i}",
                                                   actor_username=f"pc{k}")
                s.commit()
            except Exception as exc:
                errores.append(repr(exc))
                s.rollback()
        s.close()

    hilos = [threading.Thread(target=escribir, args=(k,)) for k in range(8)]
    [h.start() for h in hilos]
    [h.join() for h in hilos]
    secuencias = sorted(s for (s,) in db.query(EventoAuditoria.secuencia).filter_by(caso_id=caso_id))
    assert errores == []
    assert secuencias == list(range(1, 82))          # CASO_CREADO + 8 × 10, sin huecos ni repetidos
    assert auditoria_service.verificar_cadena(db, caso_id)["integra"]
    db.close()


@pg
def test_pg_hora_y_fecha_salen_del_servidor(postgres):
    db = postgres()
    caso = caso_service.crear_caso(db, _datos_caso("RELOJ"), creado_por="secre")
    db.commit()
    evento = db.query(EventoAuditoria).filter_by(caso_id=caso.id).one()
    del_servidor = db.execute(text("SELECT clock_timestamp()")).scalar_one()
    assert evento.timestamp_iso.endswith("+00:00")
    assert abs(del_servidor - datetime.fromisoformat(evento.timestamp_iso)) < timedelta(minutes=1)
    db.refresh(caso)
    assert abs(del_servidor - caso.creado_en) < timedelta(minutes=1)    # creado_en: now() del servidor
    en_argentina = db.execute(text(
        "SELECT (clock_timestamp() AT TIME ZONE 'America/Argentina/Buenos_Aires')::date")).scalar_one()
    assert reloj.hoy(db) == en_argentina
    db.close()


@pg
def test_pg_hash_final_se_recalcula_con_el_servidor_en_hora_argentina(postgres):
    db = postgres()
    caso = caso_service.crear_caso(db, _datos_caso("D09"), creado_por="secre")
    caso_service.cerrar_caso(db, caso, "fin de la medida", "op")
    db.commit()
    guardado = caso.hash_reporte_final
    db.expire_all()
    caso = db.get(Caso, caso.id)
    assert caso.cerrado_en.utcoffset() == timedelta(hours=-3)    # así lo devuelve la base
    assert caso_service._generar_reporte_final_hash(db, caso) == guardado
    db.close()

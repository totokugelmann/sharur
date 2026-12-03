"""Un caso cerrado es inmutable: no puede cerrarse de nuevo (validado en entrevista 25/09/2026)."""

from types import SimpleNamespace

import pytest

from app.models.caso import EstadoCaso
from app.services import caso_service


def test_no_se_puede_cerrar_un_caso_ya_cerrado():
    caso = SimpleNamespace(estado=EstadoCaso.CERRADO_MANUAL)
    with pytest.raises(ValueError):
        caso_service.cerrar_caso(None, caso, "otro motivo", "operador")


# ── La cadena de un caso cerrado queda sellada ──────────────────────
from sqlalchemy import create_engine  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402

import app.models  # noqa: E402,F401
from app.models.auditoria import EventoAuditoria, TipoEvento  # noqa: E402
from app.models.base import Base  # noqa: E402
from app.models.caso import Caso  # noqa: E402
from app.models.usuario import RolUsuario, Usuario  # noqa: E402
from app.services import auditoria_service, gating_service  # noqa: E402


@pytest.fixture
def sesiones():
    eng = create_engine("sqlite://")
    Base.metadata.create_all(eng)
    return sessionmaker(bind=eng)


def _caso_cerrado(sesiones):
    db = sesiones()
    caso = caso_service.crear_caso(db, {"numero_causa": "EXP-S", "numero_oficio": "OF-S", "caratula": "",
                                        "juzgado_interviniente": "", "fiscalia_interviniente": None,
                                        "descripcion": None}, creado_por="secre")
    db.commit()
    caso_service.cerrar_caso(db, caso, "Fin del procedimiento", "op1")
    db.commit()
    caso_id = caso.id
    db.close()
    return caso_id


def test_un_caso_cerrado_no_admite_eventos_y_el_hash_final_se_mantiene(sesiones):
    caso_id = _caso_cerrado(sesiones)
    db = sesiones()
    with pytest.raises(auditoria_service.CasoCerrado):
        auditoria_service.registrar_evento(db, caso_id=caso_id, tipo_evento=TipoEvento.ACCION_AUTORIZADA,
                                           descripcion="tarde", actor_username="op1")
    db.rollback()
    caso = db.get(Caso, caso_id)
    assert db.query(EventoAuditoria).filter_by(caso_id=caso_id).count() == 2
    assert caso_service.recalcular_hash_final(db, caso) == caso.hash_reporte_final
    db.close()


def test_el_cierre_se_controla_con_el_estado_de_la_base(sesiones):
    """Otra sesión con el caso todavía 'abierto' en memoria (doble envío del formulario) no lo cierra de nuevo."""
    db = sesiones()
    caso = caso_service.crear_caso(db, {"numero_causa": "EXP-D", "numero_oficio": "OF-D", "caratula": "",
                                        "juzgado_interviniente": "", "fiscalia_interviniente": None,
                                        "descripcion": None}, creado_por="secre")
    db.commit()
    otra = sesiones()
    vieja = otra.get(Caso, caso.id)
    assert vieja.estado == EstadoCaso.ABIERTO
    caso_service.cerrar_caso(db, caso, "Fin del procedimiento", "op1")
    db.commit()
    with pytest.raises(ValueError, match="ya se encuentra cerrado"):
        caso_service.cerrar_caso(otra, vieja, "Fin otra vez", "op1")
    otra.rollback()
    assert otra.query(EventoAuditoria).filter_by(tipo_evento=TipoEvento.CASO_CERRADO_MANUAL).count() == 1
    db.close()
    otra.close()


def test_gating_de_un_caso_cerrado_rechaza_sin_tocar_la_cadena(sesiones):
    caso_id = _caso_cerrado(sesiones)
    db = sesiones()
    op = Usuario(username="op1", password_hash="x", rol=RolUsuario.OPERADOR)
    db.add(op)
    db.commit()
    assert gating_service.evaluar_gating(db, caso_id, op, "192.168.1.2") == (False, "El caso ya se encuentra cerrado.")
    db.commit()
    assert db.query(EventoAuditoria).filter_by(caso_id=caso_id).count() == 2
    db.close()

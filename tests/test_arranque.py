"""Al iniciar, la base tiene que estar en la revisión de Alembic que espera el código."""
import os

from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from app.web import arranque

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_la_revision_del_codigo_es_la_ultima_migracion():
    cabeza = arranque.revision_del_codigo(RAIZ)
    archivos = os.listdir(os.path.join(RAIZ, "alembic", "versions"))
    assert any(a.startswith(cabeza) for a in archivos)


def test_base_al_dia():
    assert arranque.problema_de_migraciones(RAIZ, [arranque.revision_del_codigo(RAIZ)]) is None


def test_base_sin_migrar_pide_alembic_upgrade():
    aviso = arranque.problema_de_migraciones(RAIZ, ["b2d4f6a8c0e1"])
    assert "b2d4f6a8c0e1" in aviso[0] and "alembic upgrade head" in aviso[1]


def test_base_de_una_version_mas_nueva_pide_actualizar_el_codigo():
    aviso = arranque.problema_de_migraciones(RAIZ, ["ffffffffffff"])
    assert "no conoce" in aviso[0] and "git pull" in aviso[1]


def test_base_sin_registro_de_migraciones():
    for en_base in (None, []):
        assert "crear_esquema.py" in arranque.problema_de_migraciones(RAIZ, en_base)[1]


def test_lee_la_revision_de_la_base():
    db = sessionmaker(bind=create_engine("sqlite://"))()
    assert arranque.revisiones_de_la_base(db) is None              # sin la tabla
    db.execute(text("CREATE TABLE alembic_version (version_num VARCHAR(32))"))
    db.execute(text("INSERT INTO alembic_version VALUES ('b2d4f6a8c0e1')"))
    assert arranque.revisiones_de_la_base(db) == ["b2d4f6a8c0e1"]
    db.close()

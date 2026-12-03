"""El filtro de logs oculta los valores sensibles, no el mensaje entero."""
import pytest

from app.core.logging import redactar


@pytest.mark.parametrize("texto, oculto, visible", [
    ("login con password=abc123 ok", "abc123", "login con password=[REDACTED] ok"),
    ("{'password': 'abc123', 'usuario': 'op1'}", "abc123", "'usuario': 'op1'"),
    ('"apiKey": "k-999"', "k-999", '"apiKey": [REDACTED]'),
    ("Authorization: Bearer eyJhbGciOi.xyz", "eyJhbGciOi", "Authorization: [REDACTED] [REDACTED]"),
    ("postgresql+psycopg2://sharur_user:Secreta1@localhost:5432/sharur_db", "Secreta1",
     "postgresql+psycopg2://sharur_user:[REDACTED]@localhost:5432/sharur_db"),
])
def test_oculta_el_valor(texto, oculto, visible):
    limpio = redactar(texto)
    assert oculto not in limpio and visible in limpio


def test_un_error_de_contrasena_de_postgres_se_sigue_leyendo():
    texto = 'FATAL:  password authentication failed for user "sharur_user"'
    assert redactar(texto) == texto

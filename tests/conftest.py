"""Configuración común de las pruebas."""
import pytest

from app.core.config import get_settings


@pytest.fixture(autouse=True)
def evidencia_en_carpeta_temporal(tmp_path, monkeypatch):
    """La evidencia cruda que guardan las pruebas va a una carpeta temporal, nunca a la del repositorio."""
    monkeypatch.setattr(get_settings(), "EVIDENCE_STORAGE_DIR", str(tmp_path / "evidencia"))

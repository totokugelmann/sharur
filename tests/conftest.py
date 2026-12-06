"""Configuración común de las pruebas."""
import pytest

from app.core.config import get_settings


@pytest.fixture(autouse=True)
def carpetas_temporales(tmp_path, monkeypatch):
    """La evidencia cruda y las marcas de consola de las pruebas van a una carpeta temporal, nunca al repositorio."""
    monkeypatch.setattr(get_settings(), "EVIDENCE_STORAGE_DIR", str(tmp_path / "evidencia"))
    monkeypatch.setattr(get_settings(), "LOG_DIR", str(tmp_path / "logs"))

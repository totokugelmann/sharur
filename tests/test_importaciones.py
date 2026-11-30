"""Que todos los modulos del CLI importen en una instalacion limpia."""

import importlib
import pytest

MODULOS = [
    # CLI
    "app.cli.menu_analisis",
    "app.cli.sesion",
    # Servicios Core
    "app.services.analisis_ia_service",
    "app.services.cve_search_service",
    "app.services.llm_service",
    "app.services.riesgo_service",
    "app.services.reporte_service",
    "app.services.tools_service",
    "app.services.consola_service",
    "app.services.usuario_service",
    "app.services.caso_service",
    "app.services.auditoria_service",
    "app.services.orden_service",
    "app.services.gating_service",
    # app.services.cese_service,  <-- ELIMINADO
]


@pytest.mark.parametrize("modulo", MODULOS)
def test_importa(modulo):
    importlib.import_module(modulo)

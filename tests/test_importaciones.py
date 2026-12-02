"""Que todos los modulos importen en una instalacion limpia."""

import importlib
import pytest

MODULOS = [
    # Interfaz web y consola libre
    "app.web.aplicacion",
    "app.web.rutas_sesion",
    "app.web.rutas_usuarios",
    "app.web.rutas_casos",
    "app.web.rutas_operacion",
    "app.web.terminal",
    "app.cli.consola",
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
    "app.services.triage_service",
    "app.services.red_service",
]


@pytest.mark.parametrize("modulo", MODULOS)
def test_importa(modulo):
    importlib.import_module(modulo)

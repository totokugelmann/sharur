"""
Sharur SAIC - app/web/aplicacion.py

Interfaz web de Sharur. Reemplaza a la CLI: usa los mismos servicios
(alta de caso, triage, gating, análisis, auditoría, informe), así que
las reglas y la cadena de auditoría son las mismas.

    crear_app()  -> aplicación lista para uvicorn (ver sharur_web.py)
"""
import os
import secrets
from datetime import date, datetime, timedelta, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy.exc import OperationalError
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.sessions import SessionMiddleware

from app.core.config import get_settings
from app.core.logging import logger
from app.web import seguridad
from app.web.trabajos import GestorTrabajos

_AQUI = os.path.dirname(os.path.abspath(__file__))


def _zona(nombre: str):
    try:
        return ZoneInfo(nombre)
    except ZoneInfoNotFoundError:
        return timezone(timedelta(hours=-3))


def crear_app(sesiones=None, config=None, trabajos=None) -> FastAPI:
    config = config or get_settings()
    if sesiones is None:
        from app.models.base import SessionLocal
        sesiones = SessionLocal

    app = FastAPI(title="Sharur", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.config = config
    app.state.sesiones = sesiones
    app.state.trabajos = trabajos or GestorTrabajos(sesiones)
    app.state.intentos = seguridad.ControlIntentos()
    app.state.tls = bool(config.WEB_CERTIFICADO and config.WEB_CLAVE_CERTIFICADO)
    from app.web import terminal
    app.state.abrir_terminal = terminal.abrir

    secreto = config.WEB_SECRET_KEY
    if not secreto:
        secreto = secrets.token_urlsafe(32)
        # (sin la palabra que el filtro de logs oculta, para que el aviso se vea)
        logger.warning("No hay clave de firma de sesiones en el .env (ver docs/WEB.md): se generó una "
                       "al iniciar y las sesiones se pierden cada vez que se reinicia la web.")

    # El último middleware agregado es el primero en atender: primero se
    # filtra la red, después se ponen las cabeceras, después la sesión.
    app.add_middleware(SessionMiddleware, secret_key=secreto, session_cookie="sharur_sesion",
                       max_age=8 * 3600, same_site="strict", https_only=app.state.tls)
    app.add_middleware(seguridad.CabecerasSeguridad)
    app.add_middleware(seguridad.RedesPermitidas, redes=seguridad.leer_redes(config.WEB_REDES_PERMITIDAS))

    app.mount("/estaticos", StaticFiles(directory=os.path.join(_AQUI, "estaticos")), name="estaticos")

    plantillas = Jinja2Templates(directory=os.path.join(_AQUI, "plantillas"))
    zona = _zona(config.ZONA_HORARIA)

    def fecha_hora(valor) -> str:
        if not valor:
            return "—"
        if isinstance(valor, str):
            try:
                valor = datetime.fromisoformat(valor)
            except ValueError:
                return valor
        if isinstance(valor, datetime):
            if valor.tzinfo is None:
                valor = valor.replace(tzinfo=timezone.utc)
            return valor.astimezone(zona).strftime("%d/%m/%Y %H:%M:%S")
        if isinstance(valor, date):
            return valor.strftime("%d/%m/%Y")
        return str(valor)

    def fecha(valor) -> str:
        return valor.strftime("%d/%m/%Y") if isinstance(valor, date) else fecha_hora(valor)

    plantillas.env.filters["fecha_hora"] = fecha_hora
    plantillas.env.filters["fecha"] = fecha
    plantillas.env.globals["version"] = config.APP_VERSION
    app.state.plantillas = plantillas

    from app.web import rutas_casos, rutas_operacion, rutas_sesion, rutas_usuarios
    for modulo in (rutas_sesion, rutas_usuarios, rutas_casos, rutas_operacion):
        app.include_router(modulo.router)

    _manejadores(app)
    return app


def mostrar(request: Request, plantilla: str, contexto: dict | None = None,
            usuario=None, estado: int = 200) -> HTMLResponse:
    """Renderiza una página con lo que todas necesitan (usuario, CSRF, avisos)."""
    datos = {
        "usuario": usuario,
        "csrf": seguridad.token_csrf(request),
        "avisos": seguridad.tomar_avisos(request),
    }
    datos.update(contexto or {})
    return request.app.state.plantillas.TemplateResponse(request, plantilla, datos, status_code=estado)


def ir(url: str) -> RedirectResponse:
    return RedirectResponse(url, status_code=303)


def _manejadores(app: FastAPI) -> None:
    @app.exception_handler(seguridad.NoAutenticado)
    async def _no_autenticado(request: Request, exc: seguridad.NoAutenticado):
        if exc.motivo:
            seguridad.avisar(request, exc.motivo, "info")
        destino = "/ingresar"
        if request.method == "GET" and request.url.path not in ("/", "/ingresar"):
            destino += f"?siguiente={request.url.path}"
        return ir(destino)

    @app.exception_handler(seguridad.Prohibido)
    async def _prohibido(request: Request, exc: seguridad.Prohibido):
        return mostrar(request, "error.html", {"titulo": "Sin permiso", "mensaje": exc.motivo}, estado=403)

    @app.exception_handler(seguridad.NoEncontrado)
    async def _no_encontrado(request: Request, exc: seguridad.NoEncontrado):
        return mostrar(request, "error.html", {"titulo": "No encontrado", "mensaje": exc.motivo}, estado=404)

    @app.exception_handler(StarletteHTTPException)
    async def _http(request: Request, exc: StarletteHTTPException):
        if exc.status_code == 404:
            return mostrar(request, "error.html", {"titulo": "No encontrado",
                                                   "mensaje": "Esa página no existe."}, estado=404)
        return mostrar(request, "error.html", {"titulo": "Error", "mensaje": str(exc.detail)},
                       estado=exc.status_code)

    @app.exception_handler(Exception)
    async def _inesperado(request: Request, exc: Exception):
        # Lo atiende el middleware más externo, fuera de la sesión: se arma sin usuario ni avisos.
        logger.exception("Error inesperado en %s %s", request.method, request.url.path)
        respuesta = request.app.state.plantillas.TemplateResponse(request, "error.html", {
            "usuario": None, "csrf": "", "avisos": [], "titulo": "Error inesperado",
            "mensaje": "No se pudo completar la acción. El detalle quedó en la terminal donde corre Sharur "
                       "y en logs/: copialo si tenés que reportarlo.",
        }, status_code=500)
        respuesta.headers["Cache-Control"] = "no-store"
        respuesta.headers["Content-Security-Policy"] = seguridad.CSP_PAGINAS
        return respuesta

    @app.exception_handler(OperationalError)
    async def _sin_base(request: Request, exc: OperationalError):
        logger.error("Sin conexión con la base de datos: %s", exc)
        return mostrar(request, "error.html", {
            "titulo": "Sin base de datos",
            "mensaje": "No se pudo conectar con la base de datos, o se cortó la conexión. "
                       "Lo que no se llegó a confirmar no quedó guardado. Revisá que PostgreSQL esté funcionando.",
        }, estado=503)

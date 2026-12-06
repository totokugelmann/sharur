"""
Sharur SAIC - app/web/seguridad.py

Lo que protege a la interfaz web:

- RedesPermitidas: sólo se atiende a clientes de las redes configuradas
  (WEB_REDES_PERMITIDAS). Durante un procedimiento por VPN, la red del
  imputado no está en la lista y no puede llegar a la web.
- Cabeceras: la página no se puede embeber, no se cachea y sólo carga
  recursos propios.
- Sesión: cookie firmada; se vence por inactividad y se corta si el
  usuario es dado de baja.
- CSRF: todo formulario lleva un código propio de la sesión.
- Intentos de ingreso: tras varios fallos seguidos se bloquea un rato.
"""
import hmac
import ipaddress
import secrets
import threading
import time
from dataclasses import dataclass, field
from typing import Iterable

from fastapi import Depends, Request
from sqlalchemy.orm import Session

from app.models.usuario import RolUsuario, Usuario


# ── Excepciones que la aplicación convierte en páginas ──────────────
class NoAutenticado(Exception):
    """No hay sesión (o se venció): se redirige al ingreso."""

    def __init__(self, motivo: str = ""):
        self.motivo = motivo


class Prohibido(Exception):
    """El usuario no puede hacer esto (rol, caso ajeno, CSRF)."""

    def __init__(self, motivo: str = "No tenés permiso para hacer esto."):
        self.motivo = motivo


class NoEncontrado(Exception):
    def __init__(self, motivo: str = "No existe."):
        self.motivo = motivo


# ── Redes permitidas ────────────────────────────────────────────────
def leer_redes(texto: str) -> list:
    """'127.0.0.1/32, 192.168.10.0/24' -> redes. Una dirección sola vale como /32."""
    redes = []
    for parte in (texto or "").split(","):
        parte = parte.strip()
        if parte:
            redes.append(ipaddress.ip_network(parte, strict=False))
    return redes


def ip_permitida(ip: str, redes: Iterable) -> bool:
    try:
        direccion = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if direccion.version == 6 and direccion.ipv4_mapped:
        direccion = direccion.ipv4_mapped
    return any(direccion in red for red in redes)


def es_local(request: Request) -> bool:
    """El navegador corre en la misma notebook que la web."""
    cliente = request.client.host if request.client else ""
    return ip_permitida(cliente, leer_redes("127.0.0.0/8,::1/128"))


class RedesPermitidas:
    """Middleware ASGI: rechaza a quien no esté en las redes permitidas, antes de todo lo demás."""

    def __init__(self, app, redes):
        self.app = app
        self.redes = list(redes)

    async def __call__(self, scope, receive, send):
        if scope["type"] in ("http", "websocket"):
            cliente = (scope.get("client") or ("", 0))[0]
            if not ip_permitida(cliente, self.redes):
                if scope["type"] == "http":
                    cuerpo = ("<!doctype html><meta charset=utf-8><title>Kestrel</title>"
                              "<p>Esta dirección no tiene acceso a Kestrel.</p>").encode()
                    await send({"type": "http.response.start", "status": 403, "headers": [
                        (b"content-type", b"text/html; charset=utf-8"),
                        (b"content-length", str(len(cuerpo)).encode())]})
                    await send({"type": "http.response.body", "body": cuerpo})
                return
        await self.app(scope, receive, send)


# ── Cabeceras de seguridad ──────────────────────────────────────────
CSP_PAGINAS = ("default-src 'self'; style-src 'self'; img-src 'self' data:; script-src 'self'; "
               "form-action 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'")
# El informe es un HTML autocontenido con estilos propios y sin scripts.
CSP_INFORME = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; sandbox"


class CabecerasSeguridad:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        async def enviar(mensaje):
            if mensaje["type"] == "http.response.start":
                cabeceras = list(mensaje.get("headers", []))
                presentes = {k.lower() for k, _ in cabeceras}
                agregar = {
                    b"content-security-policy": CSP_PAGINAS.encode(),
                    b"x-content-type-options": b"nosniff",
                    b"x-frame-options": b"DENY",
                    b"referrer-policy": b"no-referrer",
                    b"cache-control": b"no-store",
                }
                for k, v in agregar.items():
                    if k not in presentes:
                        cabeceras.append((k, v))
                mensaje["headers"] = cabeceras
            await send(mensaje)

        await self.app(scope, receive, enviar)


# ── Sesión ──────────────────────────────────────────────────────────
def iniciar_sesion(request: Request, usuario: Usuario) -> None:
    request.session.clear()
    request.session.update({
        "uid": usuario.id,
        "csrf": secrets.token_urlsafe(32),
        "ultimo": time.time(),
    })


def cerrar_sesion(request: Request) -> None:
    request.session.clear()


def token_csrf(request: Request) -> str:
    if "csrf" not in request.session:
        request.session["csrf"] = secrets.token_urlsafe(32)
    return request.session["csrf"]


def verificar_csrf(request: Request, formulario) -> None:
    esperado = request.session.get("csrf", "")
    recibido = formulario.get("csrf", "") if formulario is not None else ""
    if not esperado or not hmac.compare_digest(str(esperado), str(recibido)):
        raise Prohibido("El formulario venció o no es válido. Volvé a cargar la página e intentá de nuevo.")


def avisar(request: Request, texto: str, tipo: str = "ok") -> None:
    """Mensaje que se muestra en la próxima página (ok | error | info)."""
    avisos = request.session.get("avisos", [])
    avisos.append({"tipo": tipo, "texto": texto})
    request.session["avisos"] = avisos


def tomar_avisos(request: Request) -> list:
    return request.session.pop("avisos", []) if "avisos" in request.session else []


# ── Dependencias de las rutas ───────────────────────────────────────
def obtener_db(request: Request):
    db = request.app.state.sesiones()
    try:
        yield db
    finally:
        db.close()


async def leer_formulario(request: Request):
    return await request.form()


def usuario_actual(request: Request, db: Session = Depends(obtener_db)) -> Usuario:
    uid = request.session.get("uid")
    if not uid:
        raise NoAutenticado()
    ahora = time.time()
    limite = request.app.state.config.WEB_INACTIVIDAD_MINUTOS * 60
    if ahora - float(request.session.get("ultimo", 0)) > limite:
        cerrar_sesion(request)
        raise NoAutenticado("La sesión se cerró por inactividad.")
    usuario = db.get(Usuario, uid)
    if usuario is None or not usuario.activo:
        cerrar_sesion(request)
        raise NoAutenticado("Tu usuario ya no está activo.")
    request.session["ultimo"] = ahora
    return usuario


def requiere(*roles: RolUsuario):
    def dependencia(usuario: Usuario = Depends(usuario_actual)) -> Usuario:
        if usuario.rol not in roles:
            raise Prohibido("Tu rol no tiene acceso a esta sección.")
        return usuario
    return dependencia


# ── Intentos de ingreso ─────────────────────────────────────────────
@dataclass
class ControlIntentos:
    """Tras `maximo` fallos en `ventana` segundos para (IP, usuario), bloquea `bloqueo` segundos."""
    maximo: int = 5
    ventana: int = 600
    bloqueo: int = 600
    _fallos: dict = field(default_factory=dict)
    _cerrojo: threading.Lock = field(default_factory=threading.Lock)

    def _clave(self, ip: str, usuario: str) -> tuple:
        return (ip, (usuario or "").strip().lower())

    def bloqueado(self, ip: str, usuario: str) -> int:
        """Segundos que faltan para poder intentar de nuevo (0 = no está bloqueado)."""
        with self._cerrojo:
            ahora = time.time()
            fallos = [t for t in self._fallos.get(self._clave(ip, usuario), []) if ahora - t < self.ventana]
            if len(fallos) >= self.maximo:
                return max(0, int(fallos[-1] + self.bloqueo - ahora))
            return 0

    def fallo(self, ip: str, usuario: str) -> None:
        with self._cerrojo:
            ahora = time.time()
            clave = self._clave(ip, usuario)
            self._fallos[clave] = [t for t in self._fallos.get(clave, []) if ahora - t < self.ventana] + [ahora]

    def exito(self, ip: str, usuario: str) -> None:
        with self._cerrojo:
            self._fallos.pop(self._clave(ip, usuario), None)

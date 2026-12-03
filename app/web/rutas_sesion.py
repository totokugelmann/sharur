"""Sharur SAIC - app/web/rutas_sesion.py · ingreso, salida e inicio según el rol."""
from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.models.usuario import RolUsuario, Usuario
from app.services import usuario_service
from app.web import seguridad
from app.web.aplicacion import ir, mostrar
from app.web.seguridad import leer_formulario, obtener_db

router = APIRouter()


def _destino_seguro(siguiente: str) -> str:
    """Sólo rutas internas: evita que un enlace lleve a otro sitio después de ingresar."""
    if siguiente and siguiente.startswith("/") and not siguiente.startswith("//") and "\\" not in siguiente:
        return siguiente
    return "/"


@router.get("/")
def inicio(usuario: Usuario = Depends(seguridad.usuario_actual)):
    return ir("/usuarios" if usuario.rol == RolUsuario.ADMIN else "/casos")


@router.get("/ingresar")
def ver_ingreso(request: Request, siguiente: str = ""):
    if request.session.get("uid"):
        return ir("/")
    return mostrar(request, "ingresar.html", {"siguiente": _destino_seguro(siguiente)})


@router.post("/ingresar")
def ingresar(request: Request, formulario=Depends(leer_formulario), db: Session = Depends(obtener_db)):
    seguridad.verificar_csrf(request, formulario)
    nombre = str(formulario.get("usuario", "")).strip().lower()
    clave = str(formulario.get("clave", ""))
    siguiente = _destino_seguro(str(formulario.get("siguiente", "")))
    ip = request.client.host if request.client else ""
    intentos = request.app.state.intentos

    espera = intentos.bloqueado(ip, nombre)
    if espera:
        return mostrar(request, "ingresar.html", {
            "siguiente": siguiente, "nombre": nombre,
            "error": f"Demasiados intentos fallidos. Probá de nuevo en {max(1, espera // 60)} minuto(s).",
        }, estado=429)

    usuario = usuario_service.autenticar(db, nombre, clave) if nombre and clave else None
    if usuario is None:
        intentos.fallo(ip, nombre)
        return mostrar(request, "ingresar.html", {
            "siguiente": siguiente, "nombre": nombre, "error": "Usuario o contraseña incorrectos.",
        }, estado=401)

    intentos.exito(ip, nombre)
    seguridad.iniciar_sesion(request, usuario)
    return ir(siguiente)


@router.post("/salir")
def salir(request: Request, formulario=Depends(leer_formulario)):
    seguridad.verificar_csrf(request, formulario)
    seguridad.cerrar_sesion(request)
    seguridad.avisar(request, "Sesión cerrada.", "info")
    return ir("/ingresar")

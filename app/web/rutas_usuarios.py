"""Sharur SAIC - app/web/rutas_usuarios.py · gestión de usuarios (sólo administrador)."""
import re

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.core.security import CLAVE_MAXIMA_BYTES, clave_demasiado_larga
from app.models.usuario import RolUsuario, Usuario
from app.services import usuario_service
from app.web import seguridad
from app.web.aplicacion import ir, mostrar
from app.web.seguridad import leer_formulario, obtener_db

router = APIRouter()
solo_admin = seguridad.requiere(RolUsuario.ADMIN)

NOMBRE_VALIDO = re.compile(r"^[a-z0-9][a-z0-9._-]{2,31}$")
CLAVE_MINIMA = 8
ROLES_CREABLES = {"secretario": RolUsuario.SECRETARIO, "operador": RolUsuario.OPERADOR}


def _listado(request: Request, db: Session, admin: Usuario, errores=None, datos=None, estado=200):
    usuarios = db.query(Usuario).order_by(Usuario.activo.desc(), Usuario.username).all()
    return mostrar(request, "usuarios.html", {
        "usuarios": usuarios, "errores": errores or [], "datos": datos or {},
        "roles": ROLES_CREABLES, "clave_minima": CLAVE_MINIMA,
    }, usuario=admin, estado=estado)


@router.get("/usuarios")
def ver_usuarios(request: Request, db: Session = Depends(obtener_db), admin: Usuario = Depends(solo_admin)):
    return _listado(request, db, admin)


@router.post("/usuarios")
def crear(request: Request, formulario=Depends(leer_formulario),
          db: Session = Depends(obtener_db), admin: Usuario = Depends(solo_admin)):
    seguridad.verificar_csrf(request, formulario)
    nombre = str(formulario.get("nombre", "")).strip().lower()
    clave = str(formulario.get("clave", ""))
    repetida = str(formulario.get("clave2", ""))
    rol = ROLES_CREABLES.get(str(formulario.get("rol", "")))

    errores = []
    if not NOMBRE_VALIDO.match(nombre):
        errores.append("El nombre de usuario lleva de 3 a 32 caracteres: letras minúsculas, números, punto, guion o guion bajo.")
    elif db.query(Usuario).filter(Usuario.username == nombre).first():
        errores.append(f"Ya existe el usuario '{nombre}' (activo o dado de baja). Elegí otro nombre.")
    if len(clave) < CLAVE_MINIMA:
        errores.append(f"La contraseña tiene que tener al menos {CLAVE_MINIMA} caracteres.")
    elif clave_demasiado_larga(clave):
        errores.append(f"La contraseña puede tener hasta {CLAVE_MAXIMA_BYTES} bytes "
                       f"({CLAVE_MAXIMA_BYTES} caracteres sin acentos; cada letra acentuada cuenta doble).")
    elif clave != repetida:
        errores.append("Las dos contraseñas no coinciden.")
    if rol is None:
        errores.append("Elegí el rol: secretario u operador.")
    if errores:
        return _listado(request, db, admin, errores, {"nombre": nombre, "rol": formulario.get("rol", "")}, 400)

    usuario_service.crear_usuario(db, nombre, clave, rol)
    seguridad.avisar(request, f"Usuario '{nombre}' creado con rol {rol.value}.")
    return ir("/usuarios")


@router.post("/usuarios/{usuario_id}/baja")
def dar_de_baja(usuario_id: int, request: Request, formulario=Depends(leer_formulario),
                db: Session = Depends(obtener_db), admin: Usuario = Depends(solo_admin)):
    seguridad.verificar_csrf(request, formulario)
    usuario = db.get(Usuario, usuario_id)
    if usuario is None:
        raise seguridad.NoEncontrado("Ese usuario no existe.")
    if usuario.id == admin.id:
        seguridad.avisar(request, "No podés darte de baja a vos mismo.", "error")
        return ir("/usuarios")
    abiertos = usuario_service.casos_abiertos(db, usuario.id) if usuario.rol == RolUsuario.OPERADOR else []
    if abiertos:
        seguridad.avisar(request, f"No se puede dar de baja a '{usuario.username}': tiene casos abiertos "
                                  f"({', '.join(abiertos)}). La asignación no se cambia y sólo ese operador puede "
                                  "cerrarlos: primero tiene que cerrarlos.", "error")
        return ir("/usuarios")
    if not usuario_service.desactivar_usuario(db, usuario.username):
        seguridad.avisar(request, f"No se puede dar de baja a '{usuario.username}'.", "error")
        return ir("/usuarios")
    seguridad.avisar(request, f"Usuario '{usuario.username}' dado de baja.")
    return ir("/usuarios")

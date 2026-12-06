"""
Sharur SAIC - app/services/usuario_service.py

Usuarios: ingreso, alta y baja lógica.
"""
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.core.security import hash_password, verify_password
from app.models.caso import Caso, EstadoCaso
from app.models.usuario import CasoOperador, RolUsuario, Usuario


def autenticar(db: Session, username: str, password: str) -> Usuario | None:
    """Verifica credenciales solo de usuarios activos. El nombre no distingue mayúsculas."""
    nombre = (username or "").strip().lower()
    user = db.query(Usuario).filter(func.lower(Usuario.username) == nombre, Usuario.activo == True).first()  # noqa: E712
    if user and verify_password(password, user.password_hash):
        return user
    return None


def crear_usuario(db: Session, username: str, password: str, rol: RolUsuario) -> Usuario:
    user = Usuario(username=username, password_hash=hash_password(password), rol=rol)
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


def casos_abiertos(db: Session, usuario_id: int) -> list[str]:
    """Expedientes de los casos abiertos asignados a este operador."""
    filas = (db.query(Caso.numero_causa).join(CasoOperador, CasoOperador.caso_id == Caso.id)
             .filter(CasoOperador.usuario_id == usuario_id, Caso.estado == EstadoCaso.ABIERTO)
             .order_by(Caso.id).all())
    return [n for (n,) in filas]


def desactivar_usuario(db: Session, username: str) -> bool:
    """
    Baja lógica: no se borra de la base para no romper la auditoría.
    Un operador con casos abiertos no se puede dar de baja: la asignación no
    se cambia y sólo él puede cerrarlos, así que quedarían abiertos para
    siempre, sin hash final.
    """
    user = db.query(Usuario).filter(Usuario.username == username).first()
    if not user or user.username == "admin":   # se protege al administrador principal
        return False
    if user.rol == RolUsuario.OPERADOR and casos_abiertos(db, user.id):
        return False
    user.activo = False
    db.commit()
    return True

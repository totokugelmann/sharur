from sqlalchemy.orm import Session
from app.core.security import hash_password, verify_password
from app.models.usuario import Usuario, RolUsuario


def autenticar(db: Session, username: str, password: str) -> Usuario | None:
    """Verifica credenciales solo de usuarios activos."""
    user = db.query(Usuario).filter(Usuario.username == username, Usuario.activo == True).first()
    if user and verify_password(password, user.password_hash):
        return user
    return None


def crear_usuario(db: Session, username: str, password: str, rol: RolUsuario) -> Usuario:
    user = Usuario(username=username, password_hash=hash_password(password), rol=rol)
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


def listar_usuarios(db: Session) -> list[Usuario]:
    """Devuelve solo los usuarios activos."""
    return db.query(Usuario).filter(Usuario.activo == True).all()


def desactivar_usuario(db: Session, username: str) -> bool:
    """Baja lógica: no se borra de la base para no romper la auditoría."""
    user = db.query(Usuario).filter(Usuario.username == username).first()
    if user and user.username != "admin": # Protegemos al admin principal
        user.activo = False
        db.commit()
        return True
    return False

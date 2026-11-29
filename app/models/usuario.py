import enum
from datetime import datetime
from sqlalchemy import Boolean, DateTime, Enum, ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column
from app.core.utils import utc_now
from app.models.base import Base


class RolUsuario(str, enum.Enum):
    ADMIN = "admin"
    SECRETARIO = "secretario"
    OPERADOR = "operador"


class Usuario(Base):
    __tablename__ = "usuarios"

    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(128), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(256))
    rol: Mapped[RolUsuario] = mapped_column(Enum(RolUsuario), default=RolUsuario.OPERADOR)
    activo: Mapped[bool] = mapped_column(Boolean, default=True)
    creado_en: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class CasoOperador(Base):
    """Tabla para asignar un solo operador a un caso."""
    __tablename__ = "casos_operadores"

    # El hecho de que caso_id sea primary_key evita que se asignen dos operadores al mismo caso
    caso_id: Mapped[int] = mapped_column(ForeignKey("casos.id"), primary_key=True)
    usuario_id: Mapped[int] = mapped_column(ForeignKey("usuarios.id"), primary_key=True)
    
    # Campos para auditar la asignación
    asignado_por: Mapped[str] = mapped_column(String(128))
    asignado_en: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)

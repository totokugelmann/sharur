import enum
from datetime import datetime
from sqlalchemy import Boolean, DateTime, Enum, ForeignKey, String, func
from sqlalchemy.orm import Mapped, mapped_column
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
    creado_en: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=func.now())


class CasoOperador(Base):
    """Tabla para asignar un solo operador a un caso."""
    __tablename__ = "casos_operadores"

    # La clave (caso_id, usuario_id) impide repetir la misma asignación. Que cada caso
    # tenga un solo operador lo controla orden_service.asignar_operador (no se reasigna).
    caso_id: Mapped[int] = mapped_column(ForeignKey("casos.id"), primary_key=True)
    usuario_id: Mapped[int] = mapped_column(ForeignKey("usuarios.id"), primary_key=True)
    
    # Campos para auditar la asignación
    asignado_por: Mapped[str] = mapped_column(String(128))
    asignado_en: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=func.now())

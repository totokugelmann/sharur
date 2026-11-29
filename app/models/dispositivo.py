import enum
from sqlalchemy import DateTime, Enum, ForeignKey, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.utils import utc_now
from app.models.base import Base


class EstadoDispositivo(str, enum.Enum):
    PENDIENTE = "pendiente"      # Detectado, esperando triage
    OBJETIVO = "objetivo"        # Autorizado para escaneo/consola
    DESCARTADO = "descartado"    # Rechazado por el operador


class Dispositivo(Base):
    __tablename__ = "dispositivos"

    id: Mapped[int] = mapped_column(primary_key=True)
    orden_id: Mapped[int] = mapped_column(ForeignKey("ordenes.id"), index=True)
    
    identificador: Mapped[str] = mapped_column(String(512), index=True)
    mac: Mapped[str] = mapped_column(String(128), nullable=True)
    senales: Mapped[str] = mapped_column(Text, nullable=True)
    
    estado: Mapped[EstadoDispositivo] = mapped_column(Enum(EstadoDispositivo), default=EstadoDispositivo.PENDIENTE)
    motivo_descarte: Mapped[str] = mapped_column(Text, nullable=True)
    
    creado_en: Mapped["DateTime"] = mapped_column(DateTime(timezone=True), default=utc_now)

    # Relaciones
    orden: Mapped["Orden"] = relationship(back_populates="dispositivos")
    hallazgos: Mapped[list["Hallazgo"]] = relationship(back_populates="dispositivo", cascade="all, delete-orphan")

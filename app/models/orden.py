import enum
from datetime import datetime, date
from sqlalchemy import Date, DateTime, Enum, ForeignKey, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.utils import utc_now
from app.models.base import Base


class EstadoOrden(str, enum.Enum):
    VIGENTE = "vigente"
    VENCIDA = "vencida"
    CERRADA = "cerrada"


class Orden(Base):
    __tablename__ = "ordenes"

    id: Mapped[int] = mapped_column(primary_key=True)
    caso_id: Mapped[int] = mapped_column(ForeignKey("casos.id"), index=True)
    
    numero_orden: Mapped[str] = mapped_column(String(128))
    juez_firmante: Mapped[str] = mapped_column(String(256))
    
    # Vigencia (Solo Fecha)
    vigente_desde: Mapped[date] = mapped_column(Date)
    vigente_hasta: Mapped[date] = mapped_column(Date)
    
    # Alcance descriptivo
    alcance: Mapped[str] = mapped_column(Text) 
    imputado_identificacion: Mapped[str] = mapped_column(String(256))
    
    # Fundamento unificado
    fundamento: Mapped[str] = mapped_column(Text)
    
    estado: Mapped[EstadoOrden] = mapped_column(Enum(EstadoOrden), default=EstadoOrden.VIGENTE)
    creado_en: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)

    # Relaciones
    caso: Mapped["Caso"] = relationship(back_populates="ordenes")
    dispositivos: Mapped[list["Dispositivo"]] = relationship(back_populates="orden", cascade="all, delete-orphan")

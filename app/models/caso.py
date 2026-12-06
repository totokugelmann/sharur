import enum
from sqlalchemy import Boolean, Enum, String, Text, func
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.models.base import Base
from sqlalchemy import DateTime


class EstadoCaso(str, enum.Enum):
    # EN_CURSO y CERRADO_AUTOMATICO no se usan: quedan porque PostgreSQL no
    # permite quitar valores de un enum.
    ABIERTO = "abierto"
    EN_CURSO = "en_curso"
    CERRADO_MANUAL = "cerrado_manual"
    CERRADO_AUTOMATICO = "cerrado_automatico"


class Caso(Base):
    __tablename__ = "casos"

    id: Mapped[int] = mapped_column(primary_key=True)

    numero_causa: Mapped[str] = mapped_column(String(128), unique=True, index=True)
    numero_oficio: Mapped[str] = mapped_column(String(128), unique=True, index=True)
    caratula: Mapped[str] = mapped_column(String(512))
    juzgado_interviniente: Mapped[str] = mapped_column(String(256))
    fiscalia_interviniente: Mapped[str] = mapped_column(String(256), nullable=True)
    descripcion: Mapped[str] = mapped_column(Text, nullable=True)

    estado: Mapped[EstadoCaso] = mapped_column(
        Enum(EstadoCaso), default=EstadoCaso.ABIERTO, nullable=False
    )
    activo: Mapped[bool] = mapped_column(Boolean, default=True)

    creado_por: Mapped[str] = mapped_column(String(128))
    creado_en: Mapped["DateTime"] = mapped_column(DateTime(timezone=True), default=func.now())

    cerrado_en: Mapped["DateTime"] = mapped_column(DateTime(timezone=True), nullable=True)
    cerrado_por: Mapped[str] = mapped_column(String(128), nullable=True)
    motivo_cierre: Mapped[str] = mapped_column(Text, nullable=True)

    hash_reporte_final: Mapped[str] = mapped_column(String(64), nullable=True)

    ordenes: Mapped[list["Orden"]] = relationship(
        back_populates="caso", cascade="all, delete-orphan"
    )
    eventos_auditoria: Mapped[list["EventoAuditoria"]] = relationship(
        back_populates="caso", cascade="all, delete-orphan"
    )

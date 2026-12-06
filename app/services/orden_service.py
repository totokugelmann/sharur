"""
Sharur SAIC - app/services/orden_service.py

Alta de un caso con su orden judicial y su operador.

El caso, la orden y la asignacion del operador se guardan en UNA sola
transaccion (crear_caso_con_orden): si cualquier paso falla, no queda
nada guardado. Un caso sin orden o sin operador no se puede operar, y
como la asignacion no se puede cambiar despues, un alta a medias dejaba
el caso inutilizable para siempre.
"""
from datetime import date, datetime

from sqlalchemy.orm import Session

from app.models.auditoria import TipoEvento
from app.models.caso import Caso
from app.models.orden import Orden
from app.models.usuario import CasoOperador, RolUsuario, Usuario
from app.services import auditoria_service, caso_service

def _largo(modelo, campo: str):
    return getattr(modelo.__table__.c[campo].type, "length", None)


# Largo máximo de los campos de texto corto, tomado de las columnas: en
# PostgreSQL un valor más largo hace fallar el alta entera ("DataError").
NOMBRES_DE_CAMPOS = {
    "numero_causa": (Caso, "El número de expediente"),
    "numero_oficio": (Caso, "El número de oficio"),
    "caratula": (Caso, "La carátula"),
    "juzgado_interviniente": (Caso, "El juzgado interviniente"),
    "fiscalia_interviniente": (Caso, "La fiscalía interviniente"),
    "numero_orden": (Orden, "El número de la orden"),
    "juez_firmante": (Orden, "El juez firmante"),
    "imputado_identificacion": (Orden, "La identificación del imputado"),
}
LARGOS_MAXIMOS = {campo: _largo(modelo, campo) for campo, (modelo, _) in NOMBRES_DE_CAMPOS.items()}


def errores_de_largo(*datos: dict) -> list[str]:
    """Un aviso por cada campo que supera el largo de su columna."""
    errores = []
    for campo, maximo in LARGOS_MAXIMOS.items():
        for d in datos:
            valor = str(d.get(campo) or "").strip()
            if maximo and len(valor) > maximo:
                errores.append(f"{NOMBRES_DE_CAMPOS[campo][1]} puede tener hasta {maximo} caracteres "
                               f"(tiene {len(valor)}).")
    return errores


CAMPOS_OBLIGATORIOS = {
    "numero_orden": "el número de la orden",
    "juez_firmante": "el juez firmante",
    "alcance": "el alcance descriptivo",
    "imputado_identificacion": "la identificación del imputado",
    "fundamento": "el fundamento legal",
}


def _a_fecha(valor, nombre: str) -> date:
    if isinstance(valor, date):
        return valor
    try:
        return datetime.strptime(str(valor).strip(), "%Y-%m-%d").date()
    except ValueError:
        raise ValueError(f"La fecha de {nombre} no es válida (formato AAAA-MM-DD).")


def validar_vigencia(desde, hasta) -> tuple[date, date]:
    """Convierte y valida la ventana de la orden: la fecha final no puede ser anterior a la inicial."""
    d = _a_fecha(desde, "inicio de vigencia")
    h = _a_fecha(hasta, "fin de vigencia")
    if h < d:
        raise ValueError(
            f"La vigencia termina ({h:%d/%m/%Y}) antes de empezar ({d:%d/%m/%Y}). Revisá las fechas del oficio."
        )
    return d, h


def validar_operador(db: Session, usuario_id) -> Usuario:
    """El usuario tiene que existir, tener rol de operador y estar activo."""
    try:
        usuario_id = int(usuario_id)
    except (TypeError, ValueError):
        raise ValueError("El ID del operador tiene que ser un número.")
    usuario = db.get(Usuario, usuario_id)
    if usuario is None:
        raise ValueError(f"No existe un usuario con ID {usuario_id}.")
    if usuario.rol != RolUsuario.OPERADOR:
        raise ValueError(f"El usuario '{usuario.username}' no tiene rol de operador.")
    if not usuario.activo:
        raise ValueError(f"El usuario '{usuario.username}' está dado de baja.")
    return usuario


def crear_orden(db: Session, caso_id: int, datos: dict) -> Orden:
    """Valida y agrega la orden a la sesión, sin confirmar: confirma quien llama."""
    for campo, nombre in CAMPOS_OBLIGATORIOS.items():
        if not str(datos.get(campo) or "").strip():
            raise ValueError(f"La orden debe incluir {nombre}.")
    desde, hasta = validar_vigencia(datos.get("vigente_desde"), datos.get("vigente_hasta"))

    orden = Orden(
        caso_id=caso_id,
        numero_orden=datos["numero_orden"].strip(),
        juez_firmante=datos["juez_firmante"].strip(),
        alcance=datos["alcance"].strip(),
        imputado_identificacion=datos["imputado_identificacion"].strip(),
        fundamento=datos["fundamento"].strip(),
        vigente_desde=desde,
        vigente_hasta=hasta,
    )
    db.add(orden)
    db.flush()
    return orden


def asignar_operador(db: Session, caso_id: int, usuario_id, asignado_por: str) -> CasoOperador:
    """Valida y agrega la asignación a la sesión, sin confirmar. No se permite reasignar."""
    if db.query(CasoOperador).filter_by(caso_id=caso_id).first():
        raise ValueError("Este caso ya tiene un operador asignado. No se permite reasignar.")
    operador = validar_operador(db, usuario_id)
    asignacion = CasoOperador(caso_id=caso_id, usuario_id=operador.id, asignado_por=asignado_por)
    db.add(asignacion)
    db.flush()
    return asignacion


def crear_caso_con_orden(db: Session, datos_caso: dict, datos_orden: dict,
                         operador_id, creado_por: str) -> Caso:
    """
    Alta completa en una sola transacción: caso, orden, operador asignado y
    sus eventos de auditoría. Si algo falla, se deshace todo y se informa
    con ValueError.
    """
    try:
        largos = errores_de_largo(datos_caso, datos_orden)
        if largos:
            raise ValueError(" ".join(largos))
        operador = validar_operador(db, operador_id)
        validar_vigencia(datos_orden.get("vigente_desde"), datos_orden.get("vigente_hasta"))

        caso = caso_service.crear_caso(db, datos_caso, creado_por=creado_por)
        orden = crear_orden(db, caso.id, datos_orden)
        asignar_operador(db, caso.id, operador.id, asignado_por=creado_por)

        auditoria_service.registrar_evento(
            db, caso_id=caso.id, tipo_evento=TipoEvento.ORDEN_CARGADA,
            descripcion=(f"Orden {orden.numero_orden} cargada (vigencia {orden.vigente_desde:%d/%m/%Y} "
                         f"al {orden.vigente_hasta:%d/%m/%Y}); operador asignado: {operador.username}."),
            actor_username=creado_por,
            detalle={
                "numero_orden": orden.numero_orden, "juez_firmante": orden.juez_firmante,
                "alcance": orden.alcance, "imputado_identificacion": orden.imputado_identificacion,
                "fundamento": orden.fundamento,
                "vigente_desde": orden.vigente_desde.isoformat(), "vigente_hasta": orden.vigente_hasta.isoformat(),
                "operador_asignado": operador.username,
            },
        )
        db.commit()
        db.refresh(caso)
        return caso
    except ValueError:
        db.rollback()
        raise
    except Exception as exc:
        db.rollback()
        raise ValueError(f"No se pudo guardar el caso; no quedó nada registrado ({type(exc).__name__}).") from exc

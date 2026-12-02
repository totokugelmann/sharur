"""
Sharur SAIC - app/cli/sesion.py
"""
import getpass
from datetime import datetime
from sqlalchemy.orm import Session

from app.core import reloj
from app.models.caso import Caso
from app.models.usuario import Usuario, RolUsuario, CasoOperador
from app.services import caso_service, usuario_service, orden_service, reporte_service


def _prompt(mensaje: str, obligatorio: bool = True, default: str = None) -> str:
    sufijo = f" [{default}]" if default else ""
    while True:
        valor = input(f"{mensaje}{sufijo}: ").strip()
        if valor: return valor
        if default is not None: return default
        if not obligatorio: return ""
        print("[!] Este campo es obligatorio.")


def _prompt_password(mensaje: str) -> str:
    while True:
        password = getpass.getpass(f"{mensaje}: ")
        if password: return password
        print("[!] La contraseña no puede estar vacía.")


def iniciar_sesion(db: Session) -> Usuario | None:
    if not usuario_service.listar_usuarios(db):
        print("\n[!] No hay usuarios en el sistema.")
        print("=== CREACIÓN DEL ADMINISTRADOR INICIAL ===")
        username = _prompt("Usuario Admin")
        password = _prompt_password("Contraseña")
        user = usuario_service.crear_usuario(db, username, password, RolUsuario.ADMIN)
        print(f"\n[+] Administrador '{user.username}' creado exitosamente.")
        return user

    print("\n" + "=" * 50)
    print("  INICIAR SESIÓN - SHARUR SAIC")
    print("=" * 50)
    
    intentos = 3
    while intentos > 0:
        username = _prompt("Usuario")
        password = _prompt_password("Contraseña")
        
        user = usuario_service.autenticar(db, username, password)
        if user:
            print(f"\n[+] Bienvenido, {user.username} (Rol: {user.rol.value.upper()})")
            return user
            
        intentos -= 1
        print(f"[!] Credenciales inválidas. Intentos restantes: {intentos}")
    
    print("[!] Demasiados intentos fallidos. Saliendo.")
    return None


def _prompt_fecha(mensaje: str) -> str:
    while True:
        fecha_str = input(f"{mensaje} (AAAA-MM-DD): ").strip()
        try:
            datetime.strptime(fecha_str, "%Y-%m-%d")
            return fecha_str
        except ValueError:
            print("[!] Formato de fecha inválido. Usá AAAA-MM-DD, por ejemplo 2026-12-01.")


def _prompt_unico(db: Session, mensaje: str, columna, nombre: str) -> str:
    """Pide un dato que no puede repetirse (expediente, oficio) y avisa antes de cargar la orden."""
    while True:
        valor = _prompt(mensaje)
        if db.query(Caso).filter(columna == valor).first() is None:
            return valor
        print(f"[!] Ya existe un caso con {nombre} '{valor}'. Ingresá otro.")


def crear_caso(db: Session, usuario: Usuario) -> Caso | None:
    """
    Alta de un caso con su orden y su operador. Primero se piden y validan
    todos los datos; recién al confirmar se guarda todo junto
    (orden_service.crear_caso_con_orden): si algo falla, no queda nada guardado.
    """
    operadores = (db.query(Usuario)
                  .filter(Usuario.rol == RolUsuario.OPERADOR, Usuario.activo == True)  # noqa: E712
                  .order_by(Usuario.id).all())
    if not operadores:
        print("\n[!] No hay operadores activos. Pedile al administrador que cree uno antes de cargar el caso:")
        print("    sin operador el caso no se puede operar, y la asignación no se puede hacer después.")
        return None

    print("\n" + "=" * 50)
    print("  NUEVO CASO Y CARGA DE ORDEN JUDICIAL")
    print("=" * 50)
    numero_expediente = _prompt_unico(db, "Número de expediente", Caso.numero_causa, "el expediente")
    numero_oficio = _prompt_unico(db, "Número de oficio", Caso.numero_oficio, "el oficio")

    print("\n=== DATOS DE LA ORDEN JUDICIAL (Art. 285) ===")
    orden_datos = {
        "numero_orden": _prompt("Número de la orden"),
        "juez_firmante": _prompt("Juez firmante"),
        "alcance": _prompt("Alcance descriptivo (Ej: Domicilio calle Falsa 123)"),
        "imputado_identificacion": _prompt("Identificación del imputado"),
        "fundamento": _prompt("Fundamento legal de la medida"),
    }
    while True:
        desde = _prompt_fecha("Fecha de inicio de vigencia")
        hasta = _prompt_fecha("Fecha de fin de vigencia")
        try:
            d, h = orden_service.validar_vigencia(desde, hasta)
            break
        except ValueError as exc:
            print(f"[!] {exc}")
    orden_datos.update(vigente_desde=desde, vigente_hasta=hasta)
    if h < reloj.hoy(db):
        print(f"[!] Atención: la orden venció el {h:%d/%m/%Y}. El sistema no va a permitir operar el caso.")

    print("\n=== ASIGNAR OPERADOR (no se puede cambiar después) ===")
    for op in operadores:
        print(f"  [{op.id}] {op.username}")
    ids_validos = {op.id for op in operadores}
    while True:
        valor = _prompt("ID del operador", default=str(operadores[0].id))
        if valor.isdigit() and int(valor) in ids_validos:
            operador = next(op for op in operadores if op.id == int(valor))
            break
        print(f"[!] Elegí uno de los IDs de la lista: {', '.join(str(i) for i in sorted(ids_validos))}.")

    print("\n--- Resumen ---")
    print(f"  Expediente: {numero_expediente}   ·   Oficio: {numero_oficio}")
    print(f"  Orden: {orden_datos['numero_orden']}   ·   Juez: {orden_datos['juez_firmante']}")
    print(f"  Vigencia: {d:%d/%m/%Y} al {h:%d/%m/%Y}")
    print(f"  Alcance: {orden_datos['alcance']}")
    print(f"  Operador asignado: {operador.username}")
    if input("\n¿Guardar el caso? (s/n): ").strip().lower() != "s":
        print("[i] No se guardó nada.")
        return None

    datos_caso = {
        "numero_causa": numero_expediente,
        "numero_oficio": numero_oficio,
        "caratula": "",
        "juzgado_interviniente": "",
        "fiscalia_interviniente": None,
        "descripcion": None,
    }
    try:
        return orden_service.crear_caso_con_orden(
            db, datos_caso, orden_datos, operador.id, creado_por=usuario.username)
    except ValueError as exc:
        print(f"\n[!] No se guardó el caso: {exc}")
        return None


def elegir_caso(db: Session, usuario: Usuario) -> Caso | None:
    if usuario.rol == RolUsuario.OPERADOR:
        query = db.query(Caso).join(CasoOperador, Caso.id == CasoOperador.caso_id).filter(
            CasoOperador.usuario_id == usuario.id, Caso.estado == "ABIERTO", Caso.activo == True
        )
    else:
        query = db.query(Caso).filter(Caso.estado == "ABIERTO", Caso.activo == True)
        
    casos = query.all()
    if not casos:
        print("\n[i] No hay casos abiertos disponibles para tu usuario.")
        return None

    print("\n=== CASOS DISPONIBLES ===")
    for c in casos:
        print(f"  [{c.id}] Exp: {c.numero_causa} | Oficio: {c.numero_oficio}")
    
    try:
        caso_id = int(_prompt("Seleccione el ID del caso (0 para cancelar)", default="0"))
        if caso_id == 0: return None
        return next((c for c in casos if c.id == caso_id), None)
    except ValueError:
        print("[!] ID inválido.")
        return None


def cerrar_caso(db: Session, caso: Caso, usuario: Usuario) -> None:
    motivo = _prompt("Motivo de cierre", obligatorio=False) or "Cierre por fin de sesión"
    try:
        caso_service.cerrar_caso(db, caso, motivo_cierre=motivo, cerrado_por=usuario.username)
        db.commit()
        print(f"\n[+] Caso #{caso.id} cerrado y sellado criptográficamente.")
        
        print("\n[*] Generando informe pericial (HTML/PDF)...")
        try:
            res = reporte_service.exportar_informe(db, caso, formato="html")
            print(f"[+] Informe generado exitosamente: {res['ruta']}")
            print(f"    Hash del informe (SHA-256): {res['hash_sha256']}")
        except Exception as e:
            print(f"[!] Advertencia: El caso se cerró, pero no se pudo generar el informe: {e}")
        
    except ValueError as exc:
        print(f"[!] No se pudo cerrar el caso: {exc}")

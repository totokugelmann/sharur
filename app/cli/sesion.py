"""
Sharur SAIC - app/cli/sesion.py

Manejo de inicio de sesión, creación de casos, asignación de operadores
y selección de casos basada en roles.
"""

import getpass
from sqlalchemy.orm import Session

from app.models.caso import Caso
from app.models.usuario import Usuario, RolUsuario, CasoOperador
from app.services import caso_service, usuario_service


def _prompt(mensaje: str, obligatorio: bool = True, default: str = None) -> str:
    sufijo = f" [{default}]" if default else ""
    while True:
        valor = input(f"{mensaje}{sufijo}: ").strip()
        if valor:
            return valor
        if default is not None:
            return default
        if not obligatorio:
            return ""
        print("[!] Este campo es obligatorio.")


def _prompt_password(mensaje: str) -> str:
    """Solicita una contraseña ocultando los caracteres en pantalla."""
    while True:
        password = getpass.getpass(f"{mensaje}: ")
        if password:
            return password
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


def crear_caso(db: Session, usuario: Usuario) -> Caso | None:
    print("\n" + "=" * 50)
    print("  NUEVO CASO")
    print("=" * 50)

    numero_expediente = _prompt("Número de expediente")
    numero_oficio     = _prompt("Número de oficio")

    datos = {
        "numero_causa": numero_expediente,
        "numero_oficio": numero_oficio,
        "caratula": "",
        "juzgado_interviniente": "",
        "fiscalia_interviniente": None,
        "descripcion": None,
    }

    try:
        caso = caso_service.crear_caso(db, datos, creado_por=usuario.username)
        db.commit()
        db.refresh(caso)
        return caso
    except ValueError as exc:
        print(f"\n[!] Error: {exc}")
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
        print(f"  [{c.id}] Exp: {c.numero_causa} | Oficio: {c.numero_oficio} | Creador: {c.creado_por}")
    
    try:
        caso_id = int(_prompt("Seleccione el ID del caso (0 para cancelar)", default="0"))
        if caso_id == 0: 
            return None
        return next((c for c in casos if c.id == caso_id), None)
    except ValueError:
        print("[!] ID inválido.")
        return None


def asignar_operador(db: Session, caso: Caso) -> None:
    operadores = db.query(Usuario).filter(Usuario.rol == RolUsuario.OPERADOR, Usuario.activo == True).all()
    
    if not operadores:
        print("\n[!] No hay operadores registrados en el sistema.")
        return

    print(f"\n=== ASIGNAR OPERADOR AL CASO #{caso.id} ===")
    for op in operadores:
        ya_asignado = db.query(CasoOperador).filter_by(caso_id=caso.id, usuario_id=op.id).first()
        estado = "(Ya asignado)" if ya_asignado else ""
        print(f"  [{op.id}] {op.username} {estado}")
        
    try:
        op_id = int(_prompt("ID del operador a asignar (0 para cancelar)", default="0"))
        if op_id == 0: 
            return
        
        op_elegido = next((o for o in operadores if o.id == op_id), None)
        if op_elegido:
            # Evitamos duplicados
            if not db.query(CasoOperador).filter_by(caso_id=caso.id, usuario_id=op_elegido.id).first():
                asignacion = CasoOperador(caso_id=caso.id, usuario_id=op_elegido.id)
                db.add(asignacion)
                db.commit()
                print(f"\n[+] Operador '{op_elegido.username}' asignado al caso exitosamente.")
            else:
                print(f"\n[i] El operador ya estaba asignado a este caso.")
    except Exception as e:
        print(f"[!] Error al asignar operador.")


def cerrar_caso(db: Session, caso: Caso, usuario: Usuario) -> None:
    motivo = _prompt("Motivo de cierre", obligatorio=False) or "Cierre por fin de sesión"
    try:
        caso_service.cerrar_caso(
            db, caso, motivo_cierre=motivo, cerrado_por=usuario.username,
        )
        db.commit()
        print(f"[+] Caso #{caso.id} cerrado y sellado criptográficamente.")
    except ValueError as exc:
        print(f"[!] No se pudo cerrar el caso: {exc}")

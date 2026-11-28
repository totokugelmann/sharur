#!/usr/bin/env python3
"""
Sharur SAIC - sharur_cli.py
Punto de entrada del CLI. Maneja login y menús según el rol.
"""

import sys

import app.models
from app.cli import sesion
from app.cli.menu_analisis import menu_analisis
from app.models.base import SessionLocal
from app.models.usuario import RolUsuario


def menu_admin(db, usuario) -> bool:
    print(f"\n=== MENÚ ADMINISTRADOR ({usuario.username}) ===")
    print("  [1] Crear usuario nuevo")
    print("  [2] Dar de baja a un usuario")
    print("  [3] Salir")
    
    op = input("Opción: ").strip()
    from app.services import usuario_service
    
    if op == "1":
        uname = sesion._prompt("Nombre de usuario")
        pwd = sesion._prompt_password("Contraseña") # <-- CAMBIO AQUÍ
        print("  Roles: [1] Secretario | [2] Operador")
        rol_op = sesion._prompt("Seleccione rol", default="2")
        rol = RolUsuario.SECRETARIO if rol_op == "1" else RolUsuario.OPERADOR
        try:
            usuario_service.crear_usuario(db, uname, pwd, rol)
            print(f"\n[+] Usuario '{uname}' creado con rol {rol.value.upper()}.")
        except Exception:
            print("\n[!] Error: El usuario ya existe.")
        return True
        
    if op == "2":
        users = usuario_service.listar_usuarios(db)
        for u in users:
            print(f"  [{u.id}] {u.username} ({u.rol.value})")
        uname = sesion._prompt("Username a dar de baja")
        if usuario_service.desactivar_usuario(db, uname):
            print("\n[+] Usuario dado de baja (Soft Delete).")
        else:
            print("\n[!] No se pudo dar de baja (verifique el nombre o no es admin).")
        return True
        
    return False


def menu_secretario(db, usuario) -> bool:
    print(f"\n=== MENÚ SECRETARIO ({usuario.username}) ===")
    print("  [1] Crear caso nuevo")
    print("  [2] Asignar operador a un caso")
    print("  [3] Seleccionar caso e intervenir")
    print("  [4] Salir")
    
    op = input("Opción: ").strip()
    
    if op == "1":
        caso = sesion.crear_caso(db, usuario)
        if caso: 
            print(f"\n[+] Caso #{caso.id} creado. Recordá asignarle un operador.")
        return True
        
    if op == "2":
        caso = sesion.elegir_caso(db, usuario)
        if caso: 
            sesion.asignar_operador(db, caso)
        return True
        
    if op == "3":
        caso = sesion.elegir_caso(db, usuario)
        if caso:
            menu_analisis(db, caso)
            sesion.cerrar_caso(db, caso, usuario)
        return True
        
    return False


def menu_operador(db, usuario) -> bool:
    print(f"\n=== MENÚ OPERADOR ({usuario.username}) ===")
    print("  [1] Ver mis casos asignados y operar")
    print("  [2] Salir")
    
    op = input("Opción: ").strip()
    
    if op == "1":
        caso = sesion.elegir_caso(db, usuario)
        if caso:
            menu_analisis(db, caso)
            sesion.cerrar_caso(db, caso, usuario)
        return True
        
    return False


def main() -> None:
    db = SessionLocal()
    try:
        usuario = sesion.iniciar_sesion(db)
        if not usuario: 
            return
            
        while True:
            if usuario.rol == RolUsuario.ADMIN:
                if not menu_admin(db, usuario): break
            elif usuario.rol == RolUsuario.SECRETARIO:
                if not menu_secretario(db, usuario): break
            elif usuario.rol == RolUsuario.OPERADOR:
                if not menu_operador(db, usuario): break
                
        print("\nSesión finalizada correctamente.")
    except KeyboardInterrupt:
        print("\n\n[!] Sesión interrumpida por el operador.")
    finally:
        db.close()


if __name__ == "__main__":
    sys.exit(main())

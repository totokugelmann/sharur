"""
Sharur SAIC - scripts/crear_admin.py

Crea un administrador desde la notebook: el primero al instalar, o uno
más. Desde la web sólo se crean secretarios y operadores, para que nadie
que llegue primero a la página pueda hacerse administrador.

Uso (desde la raíz del repo):
    python scripts/crear_admin.py
"""
import getpass
import os
import re
import sys

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(RAIZ)
sys.path.insert(0, RAIZ)

import app.models  # noqa: E402,F401
from app.core.security import CLAVE_MAXIMA_BYTES, clave_demasiado_larga  # noqa: E402
from app.models.base import SessionLocal  # noqa: E402
from app.models.usuario import RolUsuario, Usuario  # noqa: E402
from app.services import usuario_service  # noqa: E402

NOMBRE_VALIDO = re.compile(r"^[a-z0-9][a-z0-9._-]{2,31}$")
CLAVE_MINIMA = 8


def main() -> int:
    db = SessionLocal()
    try:
        nombre = input("Nombre del administrador: ").strip().lower()
        if not NOMBRE_VALIDO.match(nombre):
            print("[!] De 3 a 32 caracteres: letras minúsculas, números, punto, guion o guion bajo.")
            return 1
        if db.query(Usuario).filter(Usuario.username == nombre).first():
            print(f"[!] Ya existe el usuario '{nombre}'.")
            return 1
        clave = getpass.getpass("Contraseña: ")
        if len(clave) < CLAVE_MINIMA:
            print(f"[!] La contraseña tiene que tener al menos {CLAVE_MINIMA} caracteres.")
            return 1
        if clave_demasiado_larga(clave):
            print(f"[!] La contraseña puede tener hasta {CLAVE_MAXIMA_BYTES} bytes "
                  "(cada letra acentuada cuenta doble).")
            return 1
        if getpass.getpass("Repetí la contraseña: ") != clave:
            print("[!] Las contraseñas no coinciden.")
            return 1
        usuario_service.crear_usuario(db, nombre, clave, RolUsuario.ADMIN)
        print(f"[+] Administrador '{nombre}' creado. Ya podés ingresar a la web.")
        return 0
    finally:
        db.close()


if __name__ == "__main__":
    sys.exit(main())

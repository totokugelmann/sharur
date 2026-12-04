#!/usr/bin/env python3
"""
Sharur SAIC - sharur_web.py

Inicia la interfaz web (reemplaza a la CLI):

    python sharur_web.py

y se entra con el navegador. Por defecto sólo desde la notebook
(http://127.0.0.1:8443). Para entrar también desde la red local:
WEB_HOST=0.0.0.0, HTTPS (scripts/web/generar_certificado.sh) y la red
institucional en WEB_REDES_PERMITIDAS. Ver docs/WEB.md.
"""
import os
import sys

RAIZ = os.path.dirname(os.path.abspath(__file__))
os.chdir(RAIZ)
sys.path.insert(0, RAIZ)

LOCALES = ("127.0.0.1", "localhost", "::1")


def _comprobar_base() -> bool:
    from sqlalchemy.exc import OperationalError, ProgrammingError

    import app.models  # noqa: F401
    from app.models.base import SessionLocal
    from app.models.usuario import RolUsuario, Usuario

    from app.web.arranque import problema_de_migraciones, revisiones_de_la_base

    db = SessionLocal()
    try:
        en_base = revisiones_de_la_base(db)
        admins = db.query(Usuario).filter(Usuario.rol == RolUsuario.ADMIN, Usuario.activo == True).count()  # noqa: E712
    except OperationalError as exc:
        print(f"[!] No se pudo conectar con la base de datos: {str(exc.orig).strip().splitlines()[0]}")
        print("    Revisá que PostgreSQL esté funcionando y el DATABASE_URL del .env.")
        return False
    except ProgrammingError:
        print("[!] La base no tiene el esquema de Kestrel: python scripts/crear_esquema.py (base nueva) "
              "o alembic upgrade head (base existente).")
        return False
    finally:
        db.close()
    problema = problema_de_migraciones(RAIZ, en_base)
    if problema:
        print(f"[!] {problema[0]}")
        for linea in problema[1:]:
            print(f"    {linea}")
        return False
    if admins == 0:
        print("[!] Todavía no hay ningún administrador: creálo con  python scripts/crear_admin.py")
    return True


def _direcciones() -> list[str]:
    from app.services import red_service
    return [i.ip for i in red_service.interfaces() if i.activa]


def main() -> int:
    from app.core.config import get_settings

    s = get_settings()
    local = s.WEB_HOST in LOCALES
    tls = bool(s.WEB_CERTIFICADO and s.WEB_CLAVE_CERTIFICADO)

    if os.geteuid() == 0:
        print("[!] No inicies la web como root. Las herramientas de red usan permisos propios:")
        print("    sudo scripts/web/permisos_herramientas.sh  (una sola vez)")
        return 1
    from app.web.arranque import carpetas_sin_permiso, comando_para_arreglar
    carpetas = [s.REPORTS_DIR, s.EVIDENCE_STORAGE_DIR, s.LOG_DIR]
    malas = carpetas_sin_permiso(carpetas)
    if malas:
        print("[!] Kestrel no puede escribir en estas rutas (seguramente las creó la CLI cuando corría con sudo):")
        for ruta in malas:
            print(f"    {ruta}")
        print(f"    Arreglalo una sola vez con:  {comando_para_arreglar(carpetas)}")
        return 1
    if not local and not tls:
        print("[!] Para entrar desde la red local (WEB_HOST distinto de 127.0.0.1) hace falta HTTPS:")
        print("    scripts/web/generar_certificado.sh y WEB_CERTIFICADO / WEB_CLAVE_CERTIFICADO en el .env.")
        return 1
    for archivo in ((s.WEB_CERTIFICADO, s.WEB_CLAVE_CERTIFICADO) if tls else ()):
        if not os.path.isfile(archivo):
            print(f"[!] No existe {archivo}: generalo con scripts/web/generar_certificado.sh")
            return 1
    from app.web.seguridad import leer_redes
    try:
        redes = leer_redes(s.WEB_REDES_PERMITIDAS)
    except ValueError as exc:
        print(f"[!] WEB_REDES_PERMITIDAS no es válida: {exc}")
        return 1
    if not _comprobar_base():
        return 1

    esquema = "https" if tls else "http"
    print("=" * 64)
    print(f"  Kestrel {s.APP_VERSION} · interfaz web")
    print("=" * 64)
    if local:
        print(f"  Sólo desde esta notebook: {esquema}://127.0.0.1:{s.WEB_PUERTO}")
    else:
        print(f"  En esta notebook:  {esquema}://127.0.0.1:{s.WEB_PUERTO}")
        for ip in _direcciones():
            print(f"  Desde la red:      {esquema}://{ip}:{s.WEB_PUERTO}")
        print(f"  Redes permitidas:  {', '.join(str(r) for r in redes)}")
    print("  Ctrl+C para detenerla.\n")

    import uvicorn
    from app.web.aplicacion import crear_app
    uvicorn.run(
        crear_app(), host=s.WEB_HOST, port=s.WEB_PUERTO,
        ssl_certfile=s.WEB_CERTIFICADO or None, ssl_keyfile=s.WEB_CLAVE_CERTIFICADO or None,
        proxy_headers=False, server_header=False, log_level="info",
    )
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nWeb detenida.")

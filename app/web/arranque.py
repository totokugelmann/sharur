"""
Sharur SAIC - app/web/arranque.py

Comprobaciones antes de iniciar la web. Sin dependencias pesadas: se
importa antes que el logging (que ya escribe en LOG_DIR).

Las carpetas de datos (informes, evidencia, logs) las creaba la CLI, que
corría con sudo: quedan de root y la web, que corre con el usuario
normal, no puede escribir en ellas.
"""
import os


def carpetas_sin_permiso(carpetas, acceso=os.access, maximo: int = 6) -> list[str]:
    """Rutas (carpetas o archivos) dentro de `carpetas` en las que este usuario no puede escribir."""
    malas: list[str] = []
    for carpeta in carpetas:
        if not carpeta or not os.path.exists(carpeta):
            continue   # se crea al usarla
        for raiz, _, archivos in os.walk(carpeta):
            for ruta in [raiz, *(os.path.join(raiz, a) for a in archivos)]:
                if not acceso(ruta, os.W_OK):
                    malas.append(ruta)
                    if len(malas) >= maximo:
                        return malas
    return malas


def comando_para_arreglar(carpetas) -> str:
    return 'sudo chown -R "$USER": ' + " ".join(c.rstrip("/").removeprefix("./") for c in carpetas if c)

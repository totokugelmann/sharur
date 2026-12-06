"""
Sharur SAIC - app/web/terminal.py

Abre la consola libre en una terminal de la notebook. La web y la
terminal corren en la misma notebook: por eso el botón sólo funciona
cuando el navegador también está en la notebook.

La consola pide la contraseña del operador al abrir (la terminal no
comparte la sesión del navegador) y registra cada comando en la cadena.
"""
import os
import re
import shlex
import shutil
import subprocess
import sys
from typing import Optional

RAIZ = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PROGRAMA = os.path.join(RAIZ, "sharur_consola.py")

# Cómo recibe el comando cada terminal: "lista" = el programa y sus argumentos
# por separado; "texto" = todo en una sola cadena.
_TERMINALES = {
    "qterminal": ("-e", "texto"),
    "xfce4-terminal": ("-x", "lista"),
    "gnome-terminal": ("--", "lista"),
    "konsole": ("-e", "lista"),
    "mate-terminal": ("-x", "lista"),
    "lxterminal": ("-e", "texto"),
    "terminator": ("-x", "lista"),
    "kitty": ("", "lista"),
    "alacritty": ("-e", "lista"),
    "xterm": ("-e", "lista"),
    "x-terminal-emulator": ("-e", "lista"),
}
_PREFERENCIA = ["x-terminal-emulator", "qterminal", "xfce4-terminal", "gnome-terminal", "konsole",
                "mate-terminal", "lxterminal", "terminator", "kitty", "alacritty", "xterm"]


def elegir_terminal(preferida: str = "") -> Optional[str]:
    for nombre in ([preferida] if preferida else []) + _PREFERENCIA:
        if nombre and shutil.which(nombre):
            return nombre
    return None


def comando(terminal: str, caso_id: int, usuario: str) -> list[str]:
    if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,63}", usuario):
        raise ValueError("Nombre de usuario no válido para la consola.")
    programa = [sys.executable, PROGRAMA, "--caso", str(int(caso_id)), "--usuario", usuario]
    nombre = terminal
    if terminal == "x-terminal-emulator":   # en Debian/Kali es un enlace a la terminal elegida
        real = os.path.basename(os.path.realpath(shutil.which(terminal) or terminal))
        nombre = real if real in _TERMINALES else terminal
    opcion, forma = _TERMINALES.get(nombre, ("-e", "lista"))
    destino = shutil.which(terminal) or terminal
    if forma == "texto":
        return [destino, opcion, shlex.join(programa)]
    return [destino, *([opcion] if opcion else []), *programa]


def abrir(caso_id: int, usuario: str, preferida: str = "", lanzar=subprocess.Popen) -> list[str]:
    """Abre la terminal con la consola del caso. Devuelve el comando usado."""
    if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        raise RuntimeError("La web no está corriendo dentro del escritorio de la notebook: no hay una pantalla "
                           "donde abrir la terminal. Iniciá Kestrel desde la sesión gráfica.")
    terminal = elegir_terminal(preferida)
    if terminal is None:
        raise RuntimeError("No se encontró ninguna terminal instalada (por ejemplo qterminal o xterm). "
                           "Configurá WEB_TERMINAL en el .env.")
    cmd = comando(terminal, caso_id, usuario)
    lanzar(cmd, cwd=RAIZ, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
           stderr=subprocess.DEVNULL, start_new_session=True)
    return cmd

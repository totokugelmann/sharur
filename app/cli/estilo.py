"""
Kestrel - app/cli/estilo.py

Colores y marcos ANSI para la consola libre. Da formato sólo a lo que
imprime Kestrel (encabezados, prompt, estado, rechazos): no toca la
salida de las herramientas, ni el archivo de evidencia, ni lo que entra
en la cadena de auditoría. Si la salida no es una terminal (por ejemplo
un volcado a archivo) o está definida NO_COLOR, se desactiva y todo sale
en texto plano, para no ensuciar la captura.
"""
import os
import shutil
import sys

ACTIVO = (
    sys.stdout.isatty()
    and "NO_COLOR" not in os.environ
    and os.environ.get("TERM") != "dumb"
)

RESET = "\033[0m"
NEGRITA = "\033[1m"
TENUE = "\033[2m"
AZUL = "\033[38;5;39m"
CYAN = "\033[38;5;44m"
VERDE = "\033[38;5;35m"
ROJO = "\033[38;5;203m"
AMARILLO = "\033[38;5;179m"
GRIS = "\033[38;5;245m"


def pintar(texto: str, *codigos: str) -> str:
    """Envuelve el texto con los códigos ANSI; si el color está apagado, lo deja igual."""
    if not ACTIVO or not codigos:
        return texto
    return "".join(codigos) + texto + RESET


def _ancho(maximo: int = 74) -> int:
    try:
        cols = shutil.get_terminal_size().columns
    except OSError:
        cols = maximo
    return max(24, min(cols, maximo))


def regla(caracter: str = "─", color: str = GRIS) -> str:
    return pintar(caracter * _ancho(), color)


def encabezado(caso_id: int, causa: str, operador: str) -> str:
    """Banner de apertura de la consola."""
    ancho = _ancho()
    titulo = f"  KESTREL · Consola de intervención · Caso #{caso_id}"
    sub = f"  Operador: {operador}   ·   Causa: {causa}"
    cima = pintar("╭" + "─" * (ancho - 2) + "╮", AZUL)
    piso = pintar("╰" + "─" * (ancho - 2) + "╯", AZUL)
    def fila(texto, *codigos):
        relleno = " " * max(0, ancho - 2 - len(texto))
        return pintar("│", AZUL) + pintar(texto + relleno, *codigos) + pintar("│", AZUL)
    return "\n".join([cima, fila(titulo, NEGRITA, AZUL), fila(sub, GRIS), piso])


def prompt(target: str) -> str:
    """
    Prompt de entrada. Envuelve los códigos ANSI en \\001..\\002 para que
    readline no los cuente al medir el ancho de la línea (evita que el
    cursor salte al editar comandos largos).
    """
    if not ACTIVO:
        return f"\nkestrel({target})> "
    def inv(codigo):
        return "\001" + codigo + "\002"
    return (f"\n{inv(NEGRITA)}{inv(AZUL)}kestrel{inv(RESET)}"
            f"{inv(GRIS)}({inv(RESET)}{inv(CYAN)}{target}{inv(RESET)}"
            f"{inv(GRIS)}){inv(RESET)} ")


def inicio_salida(comando: str) -> str:
    """Marco de apertura del bloque de salida de un comando."""
    return "\n".join([
        regla(),
        pintar("▶ ", AZUL, NEGRITA) + pintar(comando, NEGRITA),
        pintar("  La salida de abajo es del equipo objetivo; lo que escribís se envía a esa sesión.", GRIS, TENUE),
        pintar("  Ctrl+C aborta el comando · 'exit' cierra una shell interactiva", GRIS, TENUE),
        regla(),
    ])


def fin_salida() -> str:
    return regla()


def estado(etiqueta: str, status: str, segundos: float, sha256: str, evidencia: str | None) -> str:
    ok = status == "ok"
    marca = pintar("✓", VERDE) if ok else pintar("⚠", AMARILLO)
    color = VERDE if ok else AMARILLO
    lineas = [
        f"{marca} {pintar(etiqueta, color, NEGRITA)} · {pintar(status, color)} · {segundos:.1f} s",
        f"  {pintar('SHA-256', GRIS)}   {sha256}",
    ]
    if evidencia:
        lineas.append(f"  {pintar('Evidencia', GRIS)} {evidencia}")
    else:
        lineas.append("  " + pintar("No se pudo guardar el archivo: el comando y su hash quedaron en la cadena.", AMARILLO))
    return "\n".join(lineas)


def info(texto: str) -> str:
    return pintar("• ", AZUL) + pintar(texto, GRIS)


def bloqueado(texto: str, etiqueta: str = "BLOQUEADO") -> str:
    return pintar(f"✗ {etiqueta} ", ROJO, NEGRITA) + pintar(texto, ROJO)


def error(texto: str) -> str:
    return pintar("✗ Error ", ROJO, NEGRITA) + pintar(texto, ROJO)

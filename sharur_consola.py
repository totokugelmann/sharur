#!/usr/bin/env python3
"""
Sharur SAIC - sharur_consola.py

Consola libre de un caso. No se abre a mano: la abre la web (botón
"Consola libre") en una terminal de la notebook.
"""
import os
import sys

RAIZ = os.path.dirname(os.path.abspath(__file__))
os.chdir(RAIZ)                 # el .env y las carpetas de evidencia son relativos a la raíz
sys.path.insert(0, RAIZ)

from app.cli.consola import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())

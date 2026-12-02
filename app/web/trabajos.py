"""
Sharur SAIC - app/web/trabajos.py

Trabajos en segundo plano: la detección de la red y el escaneo con
análisis tardan minutos. La página los lanza, muestra el avance y, al
terminar, el resultado. Cada trabajo usa su propia sesión de base; el
bloqueo por caso de la auditoría ordena sus escrituras con las del resto.

Un caso tiene como máximo un trabajo en curso. Los trabajos viven en
memoria: si se reinicia la web, los que estaban en curso se pierden (lo
que ya se confirmó en la base queda).
"""
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Callable, Optional

from app.core.logging import logger

_CONSERVAR_SEGUNDOS = 24 * 3600


@dataclass
class Trabajo:
    id: str
    caso_id: int
    usuario_id: int
    titulo: str
    volver_a: str
    estado: str = "en_curso"          # en_curso | terminado | error
    etapa: str = "En espera"
    inicio: float = field(default_factory=time.time)
    fin: Optional[float] = None
    resultado: dict = field(default_factory=dict)
    error: str = ""

    @property
    def en_curso(self) -> bool:
        return self.estado == "en_curso"

    @property
    def segundos(self) -> int:
        return int((self.fin or time.time()) - self.inicio)


class GestorTrabajos:
    def __init__(self, sesiones, hilos: int = 2, sincrono: bool = False):
        """`sincrono=True` ejecuta en el mismo hilo (pruebas)."""
        self.sesiones = sesiones
        self.sincrono = sincrono
        self._pool = None if sincrono else ThreadPoolExecutor(max_workers=hilos, thread_name_prefix="sharur")
        self._trabajos: dict[str, Trabajo] = {}
        self._cerrojo = threading.Lock()

    def obtener(self, trabajo_id: str) -> Optional[Trabajo]:
        with self._cerrojo:
            return self._trabajos.get(trabajo_id)

    def activo_del_caso(self, caso_id: int) -> Optional[Trabajo]:
        with self._cerrojo:
            return next((t for t in self._trabajos.values() if t.caso_id == caso_id and t.en_curso), None)

    def lanzar(self, caso_id: int, usuario_id: int, titulo: str,
               funcion: Callable, volver_a: str) -> Trabajo:
        """`funcion(db, trabajo)` hace el trabajo; puede ir cambiando `trabajo.etapa`."""
        with self._cerrojo:
            self._limpiar()
            en_curso = next((t for t in self._trabajos.values() if t.caso_id == caso_id and t.en_curso), None)
            if en_curso:
                raise ValueError(f"Ya hay un trabajo en curso en este caso: {en_curso.titulo}.")
            trabajo = Trabajo(id=uuid.uuid4().hex, caso_id=caso_id, usuario_id=usuario_id,
                              titulo=titulo, volver_a=volver_a)
            self._trabajos[trabajo.id] = trabajo
        if self.sincrono:
            self._ejecutar(trabajo, funcion)
        else:
            self._pool.submit(self._ejecutar, trabajo, funcion)
        return trabajo

    def _ejecutar(self, trabajo: Trabajo, funcion: Callable) -> None:
        db = self.sesiones()
        try:
            trabajo.etapa = "Iniciando"
            funcion(db, trabajo)
            db.commit()
            trabajo.estado, trabajo.etapa = "terminado", "Terminado"
        except Exception as exc:
            db.rollback()
            trabajo.estado = "error"
            trabajo.error = str(exc) or type(exc).__name__
            logger.exception("Falló el trabajo '%s' del caso %s", trabajo.titulo, trabajo.caso_id)
        finally:
            trabajo.fin = time.time()
            db.close()

    def _limpiar(self) -> None:
        ahora = time.time()
        for tid in [t.id for t in self._trabajos.values()
                    if not t.en_curso and t.fin and ahora - t.fin > _CONSERVAR_SEGUNDOS]:
            del self._trabajos[tid]

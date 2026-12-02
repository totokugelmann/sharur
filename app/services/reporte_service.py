"""
Sharur SAIC - app/services/reporte_service.py

Genera el informe pericial final en HTML/PDF.
Incluye datos de la orden judicial, el triage de equipos y separa
la evidencia dura (validada por NVD) de las sugerencias de la IA.
"""

import html
import os
import re
from typing import Optional

from sqlalchemy.orm import Session

from app.core import reloj
from app.core.logging import logger
from app.core.security import sha256_of_file
from app.core.utils import utc_now
from app.models.auditoria import EventoAuditoria, TipoEvento
from app.models.caso import Caso, EstadoCaso
from app.models.hallazgo import ConfianzaHallazgo, Hallazgo
from app.models.dispositivo import Dispositivo, EstadoDispositivo
from app.models.usuario import CasoOperador, Usuario
from app.services import auditoria_service
from app.services.riesgo_service import nivel_riesgo_global

try:
    from app.core.config import get_settings
    _REPORTS_DIR = get_settings().REPORTS_DIR
except Exception:
    _REPORTS_DIR = "./reports"


def _e(valor) -> str:
    return html.escape(str(valor if valor is not None else "-"))


def _tabla_triage(dispositivos: list[Dispositivo]) -> str:
    from app.services.triage_service import leer_senales

    if not dispositivos:
        return "<p>No se realizó detección de equipos en este caso.</p>"

    filas = []
    for d in sorted(dispositivos, key=lambda x: x.id):
        datos = leer_senales(d.senales)
        if datos:
            clasificacion = f"{_e(datos.get('tipo'))}<br><small>confianza {_e(datos.get('confianza'))} · {_e(datos.get('metodo'))}</small>"
            fabricante = _e(datos.get("fabricante"))
            senales = "<br>".join(_e(s) for s in datos.get("senales", [])) or "-"
        else:
            clasificacion, fabricante = "-", "-"
            senales = _e(d.senales or "-").replace("\n", "<br>")
        filas.append(
            "<tr>"
            f"<td>{_e(d.identificador)}</td>"
            f"<td>{_e(d.mac)}<br><small>{fabricante}</small></td>"
            f"<td>{clasificacion}</td>"
            f"<td><small>{senales}</small></td>"
            f"<td>{_e(d.estado.value.upper())}</td>"
            f"<td>{_e(d.motivo_descarte or '-')}</td>"
            "</tr>"
        )
    return (
        "<p><em>Clasificación por reglas fijas (puerta de enlace, MAC aleatoria, puertos clave y fabricante): "
        "es orientativa. La decisión de cada equipo es del operador y consta en la cadena de auditoría.</em></p>"
        "<table><thead><tr>"
        "<th>IP</th><th>MAC / fabricante</th><th>Clasificación</th><th>Señales</th><th>Decisión</th><th>Motivo de descarte</th>"
        "</tr></thead><tbody>" + "".join(filas) + "</tbody></table>"
    )


def _tabla_hallazgos(hallazgos: list[Hallazgo]) -> str:
    if not hallazgos:
        return "<p>No se registraron hallazgos en este caso.</p>"
    filas = []
    for h in hallazgos:
        nvd = f"CVSS {h.nvd_score}" if h.nvd_verificado and h.nvd_score is not None else "-"
        filas.append(
            "<tr>"
            f"<td>{_e(h.severidad.value.upper())}</td>"
            f"<td>{_e(h.cve_id)}</td>"
            f"<td>{_e(nvd)}</td>"
            f"<td>{_e(h.titulo)}</td>"
            f"<td><code>{_e(h.cita_evidencia)}</code></td>"
            "</tr>"
        )
    return (
        "<table><thead><tr>"
        "<th>Severidad</th><th>CVE</th><th>NVD Score</th><th>Título</th><th>Cita de Evidencia</th>"
        "</tr></thead><tbody>" + "".join(filas) + "</tbody></table>"
    )


def _tabla_auditoria(eventos: list[EventoAuditoria]) -> str:
    filas = []
    for e in eventos:
        filas.append(
            "<tr>"
            f"<td>{e.secuencia:04d}</td>"
            f"<td>{_e(e.tipo_evento.value)}</td>"
            f"<td>{_e(e.actor_username)}</td>"
            f"<td>{_e(e.descripcion)}</td>"
            f"<td><code>{_e(e.hash_evento)}</code></td>"
            "</tr>"
        )
    return (
        "<table><thead><tr>"
        "<th>#</th><th>Evento</th><th>Actor</th><th>Descripción</th><th>Hash Completo</th>"
        "</tr></thead><tbody>" + "".join(filas) + "</tbody></table>"
    )


def _tabla_redes(eventos: list[EventoAuditoria]) -> str:
    """Desde qué red se hizo la detección: la elige el operador y queda como evento RED_DE_TRABAJO."""
    import json
    redes = [e for e in eventos if e.tipo_evento == TipoEvento.RED_DE_TRABAJO]
    if not redes:
        return "<p><em>No se registró la red de trabajo (detección hecha con una versión anterior, o sin detección).</em></p>"
    filas = []
    for e in redes:
        d = json.loads(e.detalle_json or "{}")
        filas.append(
            f"<tr><td>{_e(e.timestamp_iso)}</td><td>{_e(d.get('nombre'))}</td>"
            f"<td>{_e(d.get('ip'))}/{_e(d.get('prefijo'))}</td><td>{_e(d.get('a_escanear'))}</td>"
            f"<td>{_e(d.get('gateway') or '-')}</td><td>{_e(e.actor_username)}</td></tr>")
    return ("<table><tr><th>Momento (UTC)</th><th>Interfaz</th><th>IP de la estación</th><th>Red escaneada</th>"
            "<th>Puerta de enlace</th><th>Operador</th></tr>" + "".join(filas) + "</table>")


def construir_html(db: Session, caso: Caso) -> str:
    # 1. Obtener datos relacionales
    orden = caso.ordenes[0] if caso.ordenes else None
    dispositivos = db.query(Dispositivo).filter(Dispositivo.orden_id == orden.id).all() if orden else []
    
    asignacion = db.query(CasoOperador).filter(CasoOperador.caso_id == caso.id).first()
    operador_asignado = "-"
    if asignacion:
        user = db.query(Usuario).filter(Usuario.id == asignacion.usuario_id).first()
        if user:
            operador_asignado = user.username

    # 2. Separar hallazgos (Evidencia vs Sugerencias)
    hallazgos_todos = (
        db.query(Hallazgo)
        .filter(Hallazgo.caso_id == caso.id)
        .order_by(Hallazgo.severidad.desc(), Hallazgo.id.asc())
        .all()
    )
    
    # Evidencia validada (CONFIRMADA o PROBABLE con CVE)
    evidencia_dura = [h for h in hallazgos_todos if h.confianza == ConfianzaHallazgo.CONFIRMADA]
    
    # Sugerencias de la IA (PROBABLE o DESCARTADA)
    sugerencias_ia = [h for h in hallazgos_todos if h.confianza != ConfianzaHallazgo.CONFIRMADA]

    eventos = (
        db.query(EventoAuditoria)
        .filter(EventoAuditoria.caso_id == caso.id)
        .order_by(EventoAuditoria.secuencia.asc())
        .all()
    )
    
    verif = auditoria_service.verificar_cadena(db, caso.id)
    nivel = nivel_riesgo_global(hallazgos_todos)
    
    # 3. Armar HTML
    html_orden = ""
    if orden:
        html_orden = f"""
        <table class="meta">
         <tr><td>Número de Orden</td><td>{_e(orden.numero_orden)}</td></tr>
         <tr><td>Juez Firmante</td><td>{_e(orden.juez_firmante)}</td></tr>
         <tr><td>Alcance Autorizado</td><td>{_e(orden.alcance)}</td></tr>
         <tr><td>Fundamento Legal</td><td>{_e(orden.fundamento)}</td></tr>
         <tr><td>Vigencia</td><td>{_e(orden.vigente_desde)} hasta {_e(orden.vigente_hasta)}</td></tr>
        </table>
        """
    else:
        html_orden = "<p><em>No se cargó una orden judicial en este caso.</em></p>"

    return f"""<!doctype html>
<html lang="es"><head><meta charset="utf-8">
<title>Informe Pericial - Caso {_e(caso.numero_causa)}</title>
<style>
 body {{ font-family: system-ui, sans-serif; margin: 2rem; color: #111; line-height: 1.5; }}
 h1, h2 {{ border-bottom: 2px solid #333; padding-bottom: .3rem; margin-top: 2rem; }}
 table {{ border-collapse: collapse; width: 100%; margin: 1rem 0; font-size: .85rem; }}
 th, td {{ border: 1px solid #aaa; padding: .5rem; text-align: left; vertical-align: top; }}
 th {{ background: #eee; }}
 code {{ font-size: .75rem; word-break: break-all; background: #f9f9f9; padding: 2px; }}
 .riesgo {{ display: inline-block; padding: .4rem 1rem; border-radius: .3rem; font-weight: bold; }}
 .critica {{ background:#b00020; color:#fff; }} .alta {{ background:#e65100; color:#fff; }}
 .media {{ background:#f9a825; }} .baja {{ background:#2e7d32; color:#fff; }}
 .informativa {{ background:#607d8b; color:#fff; }}
 .meta td:first-child {{ width: 12rem; font-weight: bold; background:#f4f4f4; }}
 .integra {{ color:#2e7d32; font-weight:bold; }} .rota {{ color:#b00020; font-weight:bold; }}
 .anexo {{ background: #fff3e0; border-left: 4px solid #ff9800; padding: 1rem; margin-top: 2rem; }}
</style></head><body>

<h1>Informe Pericial Forense — Caso {_e(caso.numero_causa)}</h1>
<p><strong>Expediente:</strong> {_e(caso.numero_causa)} | <strong>Oficio:</strong> {_e(caso.numero_oficio)}</p>
<p><strong>Operador Asignado:</strong> {_e(operador_asignado)} | <strong>Estado:</strong> {_e(caso.estado.value)}</p>
<p><strong>Creado:</strong> {_e(caso.creado_en)} | <strong>Cerrado:</strong> {_e(caso.cerrado_en)}</p>
<p><strong>Hash del Reporte Final (SHA-256):</strong><br><code>{_e(caso.hash_reporte_final)}</code></p>

<h2>1. Orden Judicial (Art. 285)</h2>
{html_orden}

<h2>2. Nivel de Riesgo Global</h2>
<p><span class="riesgo {nivel.value}">{_e(nivel.value.upper())}</span></p>
<p>Basado en {len(evidencia_dura)} hallazgo(s) validado(s) por el NIST (NVD).</p>

<h2>3. Triage de la Red Local</h2>
<p><strong>Red de trabajo</strong> (interfaz elegida por el operador para la detección):</p>
{_tabla_redes(eventos)}
{_tabla_triage(dispositivos)}

<h2>4. Evidencia Confirmada (Validada por NVD)</h2>
{_tabla_hallazgos(evidencia_dura)}

<div class="anexo">
<h2>5. Anexo: Sugerencias Orientativas de la IA</h2>
<p><em>Las siguientes observaciones fueron generadas por el modelo de lenguaje local (LLM). No cuentan con validación en la base de datos oficial del NVD y se presentan a modo de orientación para el perito, no como evidencia concluyente.</em></p>
{_tabla_hallazgos(sugerencias_ia)}
</div>

<h2>6. Cadena de Auditoría ({verif['total_eventos']} eventos)</h2>
<p>Integridad de la cadena:
 <span class="{'integra' if verif['integra'] else 'rota'}">{_e(verif['detalle'])}</span></p>
{_tabla_auditoria(eventos)}

</body></html>"""


def informes_del_caso(caso_id: int) -> list[str]:
    """Nombres de los informes generados para el caso, del más nuevo al más viejo."""
    if not os.path.isdir(_REPORTS_DIR):
        return []
    patron = re.compile(rf"^informe_caso_{int(caso_id)}_\d{{8}}_\d{{6}}\.(html|pdf)$")
    return sorted((n for n in os.listdir(_REPORTS_DIR) if patron.match(n)), reverse=True)


def ruta_informe(caso_id: int, archivo: str) -> Optional[str]:
    """Ruta del informe pedido sólo si es uno de los de ese caso (nunca una ruta arbitraria)."""
    if archivo not in informes_del_caso(caso_id):
        return None
    return os.path.join(_REPORTS_DIR, archivo)


def exportar_informe(
    db: Session, caso: Caso, formato: str = "html", registrar: Optional[bool] = None,
    actor: Optional[str] = None,
) -> dict:
    """
    Genera el informe del caso. Devuelve {'ruta', 'formato', 'hash_sha256'}.
    `actor` es quien lo pidió (por defecto, quien creó el caso).
    """
    if registrar is None:
        registrar = caso.estado == EstadoCaso.ABIERTO
        
    os.makedirs(_REPORTS_DIR, exist_ok=True)
    contenido = construir_html(db, caso)
    marca = reloj.ahora_local(db).strftime("%Y%m%d_%H%M%S")   # hora del servidor, no de la PC
    base = f"informe_caso_{caso.id}_{marca}"

    ruta_html = os.path.join(_REPORTS_DIR, base + ".html")
    with open(ruta_html, "w", encoding="utf-8") as fh:
        fh.write(contenido)

    ruta_final = ruta_html
    formato_final = "html"
    
    if formato == "pdf":
        ruta_pdf = os.path.join(_REPORTS_DIR, base + ".pdf")
        try:
            from weasyprint import HTML
            HTML(string=contenido).write_pdf(ruta_pdf)
            ruta_final, formato_final = ruta_pdf, "pdf"
        except Exception:
            pass

    hash_archivo = sha256_of_file(ruta_final)

    auditado = False
    if registrar:
        try:
            auditoria_service.registrar_evento(
                db, caso_id=caso.id, tipo_evento=TipoEvento.INFORME_EXPORTADO,
                descripcion=f"Informe exportado ({formato_final}).",
                actor_username=actor or caso.creado_por,
                detalle={"archivo": os.path.basename(ruta_final), "hash_sha256": hash_archivo},
            )
            auditado = True
        except Exception as exc:
            db.rollback()
            logger.warning(
                "No se pudo auditar la exportacion del informe (el archivo SI se genero): %s", exc
            )

    return {
        "ruta": ruta_final, "formato": formato_final,
        "hash_sha256": hash_archivo, "auditado": auditado,
    }

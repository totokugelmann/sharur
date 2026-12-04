"""
Sharur SAIC - app/services/analisis_ia_service.py

Analisis de la salida de nmap en dos vias:
  1. Determinista: por cada puerto con producto y version se buscan en la NVD
     los CVE que lo afectan (regla CPE + rango de versiones). Resultado
     CONFIRMADA; la severidad sale del CVSS oficial. Es la unica via que
     produce evidencia (seccion "Evidencia confirmada" del informe).
  2. Modelo local: propone sugerencias (configuraciones inseguras) con cita
     textual. Sin cita valida -> DESCARTADA; con cita -> PROBABLE. Nunca
     pasan a CONFIRMADA: van al anexo del informe como orientacion. Si el
     modelo nombra un CVE, se guarda solo si existe en la NVD, con la
     aclaracion de que no se verifico que afecte a esa version.
Ningun CVE queda guardado en un hallazgo sin verificar que exista en la NVD.
Repetir el analisis de un equipo no duplica los hallazgos ya guardados.
"""

import re
from typing import Callable, Optional
from sqlalchemy.orm import Session

from app.core.logging import logger
from app.models.auditoria import TipoEvento
from app.models.hallazgo import ConfianzaHallazgo, Hallazgo, SeveridadHallazgo
from app.services import auditoria_service
from app.services.cve_search_service import (
    is_cve, verificar_cve_en_nvd, buscar_cves_por_producto,
    ESTADO_VERIFICADO, ESTADO_NO_DISPONIBLE,
)
from app.services.nmap_parser import parsear_nmap
from app.services.llm_service import build_evidence_blob, find_quote_source, proponer_hallazgos

_MAPA_SEVERIDAD = {
    "critica": SeveridadHallazgo.CRITICA,
    "alta": SeveridadHallazgo.ALTA,
    "media": SeveridadHallazgo.MEDIA,
    "baja": SeveridadHallazgo.BAJA,
    "informativa": SeveridadHallazgo.INFORMATIVA,
}

# La NVD informa la severidad en ingles (CVSS v3/v2).
_MAPA_SEVERIDAD_NVD = {
    "CRITICAL": SeveridadHallazgo.CRITICA,
    "HIGH": SeveridadHallazgo.ALTA,
    "MEDIUM": SeveridadHallazgo.MEDIA,
    "LOW": SeveridadHallazgo.BAJA,
    "NONE": SeveridadHallazgo.INFORMATIVA,
}

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}")
_PUERTO_CITA_RE = re.compile(r"^\s*\|?_?\s*(\d+)/(?:tcp|udp)\b")


def _normalizar_severidad(valor: Optional[str]) -> SeveridadHallazgo:
    if not valor:
        return SeveridadHallazgo.INFORMATIVA
    return _MAPA_SEVERIDAD.get(valor.strip().lower(), SeveridadHallazgo.INFORMATIVA)


def severidad_desde_nvd(cvss_score: Optional[float], severidad_nvd: Optional[str],
                        por_defecto: SeveridadHallazgo = SeveridadHallazgo.MEDIA) -> SeveridadHallazgo:
    """Severidad oficial: primero el puntaje CVSS; si falta, la etiqueta de la NVD."""
    if cvss_score is not None:
        if cvss_score >= 9.0:
            return SeveridadHallazgo.CRITICA
        if cvss_score >= 7.0:
            return SeveridadHallazgo.ALTA
        if cvss_score >= 4.0:
            return SeveridadHallazgo.MEDIA
        if cvss_score > 0.0:
            return SeveridadHallazgo.BAJA
        return SeveridadHallazgo.INFORMATIVA
    if severidad_nvd:
        return _MAPA_SEVERIDAD_NVD.get(severidad_nvd.strip().upper(), por_defecto)
    return por_defecto


def limpiar_cves_no_verificados(texto: str, verificados: set[str]) -> str:
    return CVE_RE.sub(lambda m: m.group(0) if m.group(0) in verificados else "[CVE no verificado]", texto)


def _puerto_de_cita(cita: str) -> Optional[int]:
    """Numero de puerto de la primera linea de una cita ('21/tcp open ftp ...' -> 21)."""
    primera = (cita or "").strip().splitlines()[0] if (cita or "").strip() else ""
    m = _PUERTO_CITA_RE.match(primera)
    return int(m.group(1)) if m else None


def _ya_guardado(db, caso_id, dispositivo_id, **campos) -> bool:
    """¿Este equipo ya tiene ese hallazgo de un analisis anterior? (reintentar no duplica)."""
    if not db:
        return False
    return db.query(Hallazgo.id).filter_by(caso_id=caso_id, dispositivo_id=dispositivo_id, **campos).first() is not None


# Largos de las columnas: en PostgreSQL un valor más largo hace fallar el
# guardado (y con él la parte del modelo de todo el análisis).
LARGO_TITULO = Hallazgo.__table__.c.titulo.type.length
LARGO_COMANDO = Hallazgo.__table__.c.comando_ejecutado.type.length


def _recortar(texto: str, largo: int) -> str:
    texto = " ".join(str(texto).split())
    return texto if len(texto) <= largo else texto[:largo - 1] + "…"


def _registrar_hallazgo(db, *, cve_id, titulo, cita, descripcion, confianza, nvd_verificado, severidad):
    hallazgo = Hallazgo(
        cve_id=cve_id, titulo=_recortar(titulo, LARGO_TITULO), cita_evidencia=cita,
        descripcion=descripcion, confianza=confianza,
        nvd_verificado=nvd_verificado, severidad=severidad,
    )
    if db:
        db.add(hallazgo)
    return hallazgo


def _completar(db, h, *, caso_id, dispositivo_id, herramienta, resultado_tool, nvd_score):
    if h is not None and db:
        h.caso_id, h.dispositivo_id = caso_id, dispositivo_id
        h.herramienta_origen = herramienta
        h.comando_ejecutado = _recortar(" ".join(resultado_tool.command), LARGO_COMANDO)
        h.evidencia_cruda_hash, h.nvd_score = resultado_tool.evidence_hash, nvd_score
        db.flush()


def analizar_evidencia(
    db: Session, caso_id: int, username: str, herramienta: str, resultado_tool, dispositivo_id: Optional[int] = None,
    confirmar_parcial: Optional[Callable[[], None]] = None,
) -> list[Hallazgo]:
    """
    `confirmar_parcial`, si se pasa, se llama entre la vía NVD y la del modelo
    (la web le pasa db.commit): lo confirmado por la NVD queda firme y el caso
    no queda bloqueado mientras el modelo trabaja, que puede tardar minutos.
    """

    if resultado_tool.status not in ("ok", "error"):
        return []

    texto_para_ia = resultado_tool.output
    hallazgos_persistidos = []
    puertos_confirmados: set[int] = set()
    cves_registrados: set[str] = set()
    comunes = dict(caso_id=caso_id, dispositivo_id=dispositivo_id,
                   herramienta=herramienta, resultado_tool=resultado_tool)

    # --- 1. VIA DETERMINISTA (NVD por producto y version) ---
    if herramienta == "nmap":
        puertos = parsear_nmap(resultado_tool.output)
        if not puertos:
            logger.info("Nmap no encontró puertos abiertos. Omitiendo análisis.")
            return []

        for p in puertos:
            # Sin producto y version no hay rango que comparar contra la regla CPE.
            if not (p.producto and p.version):
                continue

            busqueda = buscar_cves_por_producto(p.producto, p.version)

            if busqueda.estado == ESTADO_NO_DISPONIBLE:
                print(f"\n[!] Advertencia: NVD no respondio para {p.producto} {p.version}.")
                auditoria_service.registrar_evento(
                    db, caso_id=caso_id, tipo_evento=TipoEvento.NVD_NO_DISPONIBLE,
                    descripcion=f"NVD no disponible para {p.producto} {p.version}: verificacion incompleta.",
                    actor_username=username, dispositivo_id=dispositivo_id,
                    detalle={"puerto": p.puerto, "error": busqueda.error},
                )
                continue

            if busqueda.estado != ESTADO_VERIFICADO:
                continue

            # Qué se consultó y cuántos CVE afectan a esa versión (el informe lo muestra).
            total = busqueda.total if busqueda.total is not None else len(busqueda.cves)
            texto = (f"Consulta a la NVD: {p.producto} {p.version} (puerto {p.puerto}/{p.protocolo}), "
                     f"buscado como '{busqueda.termino or p.producto}': {total} CVE afectan a esa versión")
            if total > len(busqueda.cves):
                texto += f"; se registran los {len(busqueda.cves)} de mayor CVSS"
            if busqueda.incompleta:
                texto += "; la NVD tenía más resultados de los que devuelve una consulta (puede faltar alguno)"
            auditoria_service.registrar_evento(
                db, caso_id=caso_id, tipo_evento=TipoEvento.ACCION_AUTORIZADA, descripcion=texto + ".",
                actor_username=username, dispositivo_id=dispositivo_id,
                detalle={"consulta_nvd": True, "puerto": p.puerto, "protocolo": p.protocolo,
                         "producto": p.producto, "version": p.version, "termino": busqueda.termino or p.producto,
                         "total": total, "registrados": [c.cve_id for c in busqueda.cves],
                         "incompleta": busqueda.incompleta},
            )

            for cve in busqueda.cves:
                if cve.cve_id in cves_registrados:
                    continue  # el mismo CVE en otro puerto (ej. Samba en 139 y 445)
                cves_registrados.add(cve.cve_id)
                puertos_confirmados.add(p.puerto)
                if _ya_guardado(db, caso_id, dispositivo_id, cve_id=cve.cve_id,
                                confianza=ConfianzaHallazgo.CONFIRMADA):
                    continue  # confirmado en un analisis anterior de este equipo

                cpe_info = f"\n[CPE] coincidencia CPE: {cve.cpe_coincidente}" if getattr(cve, "cpe_coincidente", None) else ""
                h = _registrar_hallazgo(
                    db, cve_id=cve.cve_id, titulo=f"{cve.cve_id} en {p.producto} {p.version} (puerto {p.puerto}/{p.protocolo})",
                    cita=p.linea,
                    descripcion=f"[NVD] {cve.descripcion}{cpe_info}",
                    confianza=ConfianzaHallazgo.CONFIRMADA,
                    nvd_verificado=True,
                    severidad=severidad_desde_nvd(cve.cvss_score, cve.severidad_nvd),
                )
                _completar(db, h, nvd_score=cve.cvss_score, **comunes)
                hallazgos_persistidos.append(h)

                auditoria_service.registrar_evento(
                    db, caso_id=caso_id, tipo_evento=TipoEvento.HALLAZGO_VALIDADO,
                    descripcion=f"CVE {cve.cve_id} confirmado por NVD en {p.producto} {p.version} (puerto {p.puerto}).",
                    actor_username=username, dispositivo_id=dispositivo_id,
                    detalle={"cve_id": cve.cve_id, "nvd_verificado": True, "cvss": cve.cvss_score,
                             "cita_evidencia": p.linea},
                )

    if confirmar_parcial is not None:
        confirmar_parcial()

    # --- 2. VIA DEL MODELO LOCAL (sugerencias) ---
    lineas_relevantes = []
    for linea in texto_para_ia.splitlines():
        if "open" in linea.lower() or "VERSION" in linea or "|_" in linea:
            if any(ruido in linea for ruido in ["ssl-cert", "Not valid", "ssl-date", "ssh-hostkey", "clock-skew"]):
                continue
            lineas_relevantes.append(linea)

    if not lineas_relevantes:
        return hallazgos_persistidos

    evidence_blob = build_evidence_blob(herramienta, "\n".join(lineas_relevantes))
    auditoria_service.registrar_evento(
        db, caso_id=caso_id, tipo_evento=TipoEvento.ACCION_AUTORIZADA,
        descripcion=(f"Evidencia de '{herramienta}' enviada al modelo local: sus sugerencias van al anexo, "
                     "no son evidencia."),
        actor_username=username, dispositivo_id=dispositivo_id,
        detalle={"herramienta": herramienta, "evidencia_hash": resultado_tool.evidence_hash},
    )

    try:
        propuestas, fue_truncado = proponer_hallazgos(evidence_blob)
    except ConnectionError:
        print("\n[!] Advertencia: el modelo local (Ollama) no respondió. Se conservan los hallazgos de la NVD.")
        return hallazgos_persistidos

    if fue_truncado:
        print(f"\n[!] Advertencia: la respuesta del modelo se cortó. Se recuperaron {len(propuestas)} hallazgos.")

    nvd_caida = False
    for propuesta in propuestas:
        cita = propuesta.get("cita_evidencia", "")
        cve_propuesto = (propuesta.get("cve_id") or "").strip().upper() or None

        # Un puerto que ya tiene un CVE confirmado no necesita la sugerencia generica del modelo.
        if _puerto_de_cita(cita) in puertos_confirmados and not cve_propuesto:
            continue
        if cve_propuesto and cve_propuesto in cves_registrados:
            continue

        # Recortado antes de comparar: así se compara con lo que quedó guardado.
        titulo = _recortar(propuesta.get("titulo") or "Hallazgo sin titulo", LARGO_TITULO)
        if _ya_guardado(db, caso_id, dispositivo_id, titulo=titulo, cita_evidencia=cita):
            continue  # la misma sugerencia de un analisis anterior de este equipo
        descripcion = propuesta.get("descripcion", "")
        severidad = _normalizar_severidad(propuesta.get("severidad_sugerida"))
        cve_guardado, nota_nvd = None, ""

        if not find_quote_source(cita, texto_para_ia):
            confianza = ConfianzaHallazgo.DESCARTADA
        else:
            # Es una sugerencia del modelo: queda PROBABLE (anexo) aunque el CVE exista.
            confianza = ConfianzaHallazgo.PROBABLE
            if cve_propuesto and is_cve(cve_propuesto):
                v = verificar_cve_en_nvd(cve_propuesto)
                if v.existe:
                    cve_guardado = cve_propuesto
                    cves_registrados.add(cve_propuesto)
                    cvss = f" (CVSS {v.cvss_score})" if v.cvss_score is not None else ""
                    nota_nvd = (f"\n\n[NVD] {cve_propuesto} existe en la NVD{cvss}, pero no se verificó que afecte "
                                "a esta versión: es una sugerencia del modelo, no evidencia.")
                    if v.descripcion:
                        nota_nvd += f" Descripción en la NVD: {v.descripcion}"
                elif v.estado == ESTADO_NO_DISPONIBLE:
                    nvd_caida = True
                    nota_nvd = "\n\n[NVD no disponible: CVE sin verificar]"

        descripcion = limpiar_cves_no_verificados(descripcion, {cve_guardado} if cve_guardado else set()) + nota_nvd

        h = _registrar_hallazgo(
            db, cve_id=cve_guardado,
            titulo=titulo, cita=cita, descripcion=descripcion, confianza=confianza,
            nvd_verificado=False, severidad=severidad,
        )
        _completar(db, h, nvd_score=None, **comunes)
        hallazgos_persistidos.append(h)

        auditoria_service.registrar_evento(
            db, caso_id=caso_id,
            tipo_evento=TipoEvento.HALLAZGO_IA_PROPUESTO if confianza != ConfianzaHallazgo.DESCARTADA else TipoEvento.HALLAZGO_DESCARTADO,
            descripcion=f"Sugerencia del modelo '{titulo}' -> confianza={confianza.value} (anexo, no es evidencia).",
            actor_username=username, dispositivo_id=dispositivo_id,
            detalle={"cve_propuesto": cve_propuesto, "cve_existe_en_nvd": cve_guardado is not None,
                     "confianza": confianza.value, "cita_evidencia": cita},
        )

    if nvd_caida:
        print("\n[!] Advertencia: la NVD no respondió al verificar un CVE propuesto por el modelo; quedó sin verificar.")

    return hallazgos_persistidos

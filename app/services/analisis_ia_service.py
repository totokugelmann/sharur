"""
Sharur SAIC - app/services/analisis_ia_service.py

Analisis de la salida de nmap en dos vias:
  1. Determinista: por cada puerto con producto y version se buscan en la NVD
     los CVE que lo afectan (regla CPE + rango de versiones). Resultado
     CONFIRMADA; la severidad sale del CVSS oficial.
  2. Modelo local: propone hallazgos adicionales (configuraciones inseguras)
     con cita textual. Sin cita valida -> DESCARTADA; con cita -> PROBABLE,
     salvo que el CVE que proponga exista en la NVD.
Ningun CVE queda guardado en un hallazgo sin verificacion en la NVD.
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


def _registrar_hallazgo(db, *, cve_id, titulo, cita, descripcion, confianza, nvd_verificado, severidad):
    hallazgo = Hallazgo(
        cve_id=cve_id, titulo=titulo, cita_evidencia=cita,
        descripcion=descripcion, confianza=confianza,
        nvd_verificado=nvd_verificado, severidad=severidad,
    )
    if db:
        db.add(hallazgo)
    return hallazgo


def _completar(db, h, *, caso_id, dispositivo_id, herramienta, resultado_tool, nvd_score):
    if h is not None and db:
        h.caso_id, h.dispositivo_id = caso_id, dispositivo_id
        h.herramienta_origen, h.comando_ejecutado = herramienta, " ".join(resultado_tool.command)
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
                    db, caso_id=caso_id, tipo_evento=TipoEvento.HALLAZGO_IA_PROPUESTO,
                    descripcion=f"NVD no disponible para {p.producto} {p.version}: verificacion incompleta.",
                    actor_username=username, dispositivo_id=dispositivo_id,
                    detalle={"puerto": p.puerto, "error": busqueda.error},
                )
                continue

            if busqueda.estado != ESTADO_VERIFICADO:
                continue

            for cve in busqueda.cves:
                if cve.cve_id in cves_registrados:
                    continue  # el mismo CVE en otro puerto (ej. Samba en 139 y 445)
                cves_registrados.add(cve.cve_id)
                puertos_confirmados.add(p.puerto)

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
        db, caso_id=caso_id, tipo_evento=TipoEvento.HALLAZGO_IA_PROPUESTO,
        descripcion=f"Evidencia de '{herramienta}' enviada al modelo para analisis.",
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

        titulo = propuesta.get("titulo", "Hallazgo sin titulo")
        descripcion = propuesta.get("descripcion", "")
        severidad = _normalizar_severidad(propuesta.get("severidad_sugerida"))
        nvd_verificado, nvd_score = False, None

        if not find_quote_source(cita, texto_para_ia):
            confianza = ConfianzaHallazgo.DESCARTADA
        else:
            confianza = ConfianzaHallazgo.PROBABLE
            if cve_propuesto and is_cve(cve_propuesto):
                v = verificar_cve_en_nvd(cve_propuesto)
                if v.existe:
                    nvd_verificado, nvd_score = True, v.cvss_score
                    confianza = ConfianzaHallazgo.CONFIRMADA
                    severidad = severidad_desde_nvd(v.cvss_score, v.severidad_nvd, severidad)
                    cves_registrados.add(cve_propuesto)
                    if v.descripcion:
                        descripcion = f"{descripcion}\n\n[NVD] {v.descripcion}"
                elif v.estado == ESTADO_NO_DISPONIBLE:
                    nvd_caida = True
                    descripcion = f"{descripcion}\n\n[NVD no disponible: CVE sin verificar]"

        if not nvd_verificado:
            descripcion = limpiar_cves_no_verificados(descripcion, set())

        h = _registrar_hallazgo(
            db, cve_id=cve_propuesto if nvd_verificado else None,
            titulo=titulo, cita=cita, descripcion=descripcion, confianza=confianza,
            nvd_verificado=nvd_verificado, severidad=severidad,
        )
        _completar(db, h, nvd_score=nvd_score, **comunes)
        hallazgos_persistidos.append(h)

        auditoria_service.registrar_evento(
            db, caso_id=caso_id,
            tipo_evento=TipoEvento.HALLAZGO_VALIDADO if confianza != ConfianzaHallazgo.DESCARTADA else TipoEvento.HALLAZGO_DESCARTADO,
            descripcion=f"Hallazgo '{titulo}' -> confianza={confianza.value}.",
            actor_username=username, dispositivo_id=dispositivo_id,
            detalle={"cve_propuesto": cve_propuesto, "confianza": confianza.value,
                     "nvd_verificado": nvd_verificado, "cita_evidencia": cita},
        )

    if nvd_caida:
        print("\n[!] Advertencia: la NVD no respondió al verificar un CVE propuesto por el modelo; quedó sin verificar.")

    return hallazgos_persistidos

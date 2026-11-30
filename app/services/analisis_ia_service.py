"""
Sharur SAIC - app/services/analisis_ia_service.py
"""

import re
from typing import Optional
from sqlalchemy.orm import Session

from app.core.logging import logger
from app.models.auditoria import TipoEvento
from app.models.hallazgo import ConfianzaHallazgo, Hallazgo, SeveridadHallazgo
from app.services import auditoria_service
from app.services.cve_search_service import (
    is_cve, verificar_cve_en_nvd, buscar_cves_por_producto, 
    ResultadoBusquedaCVE, CveEncontrado, ESTADO_VERIFICADO, ESTADO_NO_DISPONIBLE
)
from app.services.nmap_parser import parsear_nmap
from app.services.llm_service import (
    build_evidence_blob, find_quote_source, proponer_hallazgos, clasificar_dispositivo
)

_MAPA_SEVERIDAD = {
    "critica": SeveridadHallazgo.CRITICA,
    "alta": SeveridadHallazgo.ALTA,
    "media": SeveridadHallazgo.MEDIA,
    "baja": SeveridadHallazgo.BAJA,
    "informativa": SeveridadHallazgo.INFORMATIVA,
}

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}")

def _normalizar_severidad(valor: Optional[str]) -> SeveridadHallazgo:
    if not valor: return SeveridadHallazgo.INFORMATIVA
    return _MAPA_SEVERIDAD.get(valor.strip().lower(), SeveridadHallazgo.INFORMATIVA)

def limpiar_cves_no_verificados(texto: str, verificados: set[str]) -> str:
    return CVE_RE.sub(lambda m: m.group(0) if m.group(0) in verificados else "[CVE no verificado]", texto)

def _registrar_hallazgo(db, *, cve_id, titulo, cita, descripcion, confianza, nvd_verificado, severidad):
    hallazgo = Hallazgo(
        cve_id=cve_id, titulo=titulo, cita_evidencia=cita,
        descripcion=descripcion, confianza=confianza,
        nvd_verificado=nvd_verificado, severidad=severidad,
    )
    if db:
        db.add(hallazgo)
    return hallazgo


def analizar_evidencia(
    db: Session, caso_id: int, username: str, herramienta: str, resultado_tool, dispositivo_id: Optional[int] = None
) -> list[Hallazgo]:
    
    if resultado_tool.status not in ("ok", "error"): return []

    texto_para_ia = resultado_tool.output
    hallazgos_persistidos = []
    puertos_confirmados = set()

    if herramienta == "nmap":
        puertos = parsear_nmap(resultado_tool.output)
        if not puertos:
            logger.info("Nmap no encontró puertos abiertos. Omitiendo análisis de IA.")
            return []

        for p in puertos:
            if not p.producto:
                continue
                
            busqueda = buscar_cves_por_producto(p.producto, p.version)
            
            if busqueda.estado == ESTADO_NO_DISPONIBLE:
                print(f"\n[!] Advertencia: NVD no respondio (error: {busqueda.error}).")
                auditoria_service.registrar_evento(
                    db, caso_id=caso_id, tipo_evento=TipoEvento.HALLAZGO_IA_PROPUESTO,
                    descripcion="Fallo de conexión con la NVD.",
                    actor_username=username, dispositivo_id=dispositivo_id,
                    detalle={"error": busqueda.error}
                )
                continue
                
            if busqueda.estado == ESTADO_VERIFICADO:
                for cve in busqueda.cves:
                    linea_original = None
                    for linea in resultado_tool.output.splitlines():
                        if f"{p.puerto}/tcp" in linea:
                            linea_original = linea.strip()
                            break
                    if not linea_original:
                        linea_original = f"{p.puerto}/tcp open {p.servicio} {p.producto} {p.version}".strip()

                    cpe_info = f"\n[CPE] coincidencia CPE: {cve.cpe_coincidente}" if getattr(cve, 'cpe_coincidente', None) else ""
                    
                    h = _registrar_hallazgo(
                        db, cve_id=cve.cve_id, titulo=f"{cve.cve_id} en {p.producto} {p.version}",
                        cita=linea_original,
                        descripcion=f"{cve.descripcion}{cpe_info}",
                        confianza=ConfianzaHallazgo.CONFIRMADA,
                        nvd_verificado=True, severidad=_normalizar_severidad(cve.severidad_nvd)
                    )
                    if h and db:
                        h.caso_id, h.dispositivo_id = caso_id, dispositivo_id
                        h.herramienta_origen, h.comando_ejecutado = herramienta, " ".join(resultado_tool.command)
                        h.evidencia_cruda_hash, h.nvd_score = resultado_tool.evidence_hash, cve.cvss_score
                        db.flush()
                        
                    hallazgos_persistidos.append(h)
                    puertos_confirmados.add(p.puerto)
                    
                    auditoria_service.registrar_evento(
                        db, caso_id=caso_id, tipo_evento=TipoEvento.HALLAZGO_VALIDADO,
                        descripcion=f"CVE {cve.cve_id} confirmado por NVD en {p.producto}.",
                        actor_username=username, dispositivo_id=dispositivo_id,
                        detalle={"cve_id": cve.cve_id, "nvd_verificado": True}
                    )

    lineas_relevantes = []
    for linea in texto_para_ia.splitlines():
        if "open" in linea.lower() or "VERSION" in linea or "|_" in linea:
            if any(ruido in linea for ruido in ["ssl-cert", "Not valid", "ssl-date", "ssh-hostkey", "clock-skew"]):
                continue
            lineas_relevantes.append(linea)
            
    if lineas_relevantes:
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
            print("\n[!] Advertencia: El modelo local (Ollama) no respondió. Se conservan los hallazgos de NVD.")
            return hallazgos_persistidos
            
        if fue_truncado:
            print(f"\n[!] ADVERTENCIA: El modelo generó demasiados datos y se cortó. Se recuperaron {len(propuestas)} hallazgos.")

        for propuesta in propuestas:
            cita = propuesta.get("cita_evidencia", "")
            cve_id = propuesta.get("cve_id")
            
            if any(str(p) in cita for p in puertos_confirmados):
                continue
                
            titulo = propuesta.get("titulo", "Hallazgo sin titulo")
            descripcion = propuesta.get("descripcion", "")
            severidad_sugerida = _normalizar_severidad(propuesta.get("severidad_sugerida"))
            cita_valida = find_quote_source(cita, texto_para_ia)

            if not cita_valida:
                confianza = ConfianzaHallazgo.DESCARTADA
                nvd_verificado = False
                nvd_score = None
                severidad_final = severidad_sugerida
            else:
                nvd_verificado = False
                nvd_score = None
                severidad_final = severidad_sugerida
                
                if cve_id and is_cve(cve_id):
                    verificacion = verificar_cve_en_nvd(cve_id)
                    if verificacion.existe:
                        nvd_verificado = True
                        nvd_score = verificacion.cvss_score
                        confianza = ConfianzaHallazgo.CONFIRMADA
                        if nvd_score is not None:
                            if nvd_score >= 9.0: severidad_final = SeveridadHallazgo.CRITICA
                            elif nvd_score >= 7.0: severidad_final = SeveridadHallazgo.ALTA
                            elif nvd_score >= 4.0: severidad_final = SeveridadHallazgo.MEDIA
                            else: severidad_final = SeveridadHallazgo.BAJA
                    else:
                        confianza = ConfianzaHallazgo.PROBABLE
                else:
                    confianza = ConfianzaHallazgo.PROBABLE

            if not nvd_verificado:
                descripcion = limpiar_cves_no_verificados(descripcion, set())

            h = _registrar_hallazgo(
                db, cve_id=cve_id if (cve_id and is_cve(cve_id)) else None,
                titulo=titulo, cita=cita, descripcion=descripcion, confianza=confianza,
                nvd_verificado=nvd_verificado, severidad=severidad_final
            )
            if h and db:
                h.caso_id, h.dispositivo_id = caso_id, dispositivo_id
                h.herramienta_origen, h.comando_ejecutado = herramienta, " ".join(resultado_tool.command)
                h.evidencia_cruda_hash, h.nvd_score = resultado_tool.evidence_hash, nvd_score
                db.flush()
                
            hallazgos_persistidos.append(h)

            auditoria_service.registrar_evento(
                db, caso_id=caso_id, tipo_evento=TipoEvento.HALLAZGO_VALIDADO if confianza != ConfianzaHallazgo.DESCARTADA else TipoEvento.HALLAZGO_DESCARTADO,
                descripcion=f"Hallazgo '{titulo}' -> confianza={confianza.value}.",
                actor_username=username, dispositivo_id=dispositivo_id,
                detalle={"cve_id": cve_id, "confianza": confianza.value, "nvd_verificado": nvd_verificado}
            )

    return hallazgos_persistidos


def identificar_dispositivos_red(db, caso_id, username, resultado_arp, resultado_nmap):
    equipos = []
    
    # 1. Agrupar los puertos de Nmap por IP
    nmap_por_ip = {}
    ip_actual = None
    for linea in resultado_nmap.output.splitlines():
        # Detectar el inicio del reporte de una IP
        match_ip = re.search(r"Nmap scan report for (?:[^\s]+ \()?([\d\.]+)\)?", linea)
        if match_ip:
            ip_actual = match_ip.group(1)
            nmap_por_ip[ip_actual] = []
        elif "open" in linea.lower() and ip_actual:
            nmap_por_ip[ip_actual].append(linea.strip())

    # 2. Iterar por los equipos que encontró ARP
    for linea in resultado_arp.output.splitlines():
        match = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F:]{17})\s+(.+)", linea)
        if match:
            ip, mac, vendor = match.group(1), match.group(2), match.group(3)
            
            # Solo tomar los puertos de ESTA IP específica
            puertos_abiertos = nmap_por_ip.get(ip, [])
            senales = "Puertos:\n" + ("\n".join(puertos_abiertos) if puertos_abiertos else "Ninguno")
            
            sugerencia = {"tipo": "Indeterminado", "confianza": "baja", "razon": "Heurística base"}
            
            if db:
                sugerencia = clasificar_dispositivo(mac, vendor, senales)
                
                # Validación de alucinaciones básica
                razon = sugerencia.get("razon", "").lower()
                vendor_lower = vendor.lower()
                if "apple" in razon and "apple" not in vendor_lower:
                    sugerencia = {"tipo": "Indeterminado", "confianza": "baja", "razon": "El modelo alucinó el fabricante."}
                
                auditoria_service.registrar_evento(
                    db, caso_id=caso_id, tipo_evento=TipoEvento.HALLAZGO_IA_PROPUESTO,
                    descripcion=f"IA sugiere que dispositivo con MAC {mac} es: {sugerencia.get('tipo')}.",
                    actor_username=username,
                    detalle={"mac": mac, "vendor": vendor, "senales": senales, "sugerencia": sugerencia}
                )
            
            equipos.append({
                "ip": ip, "mac": mac, "vendor": vendor, "senales": senales,
                "tipo": sugerencia.get("tipo", "Indeterminado"), "sugerencia": sugerencia
            })
            
    return equipos

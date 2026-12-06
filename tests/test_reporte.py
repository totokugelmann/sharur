"""Exportacion del informe: genera HTML con evidencia y cadena, y lo audita con su hash."""


import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import app.models  # noqa: F401
from app.models.base import Base
from app.models.hallazgo import ConfianzaHallazgo, Hallazgo, SeveridadHallazgo
from app.services import caso_service, reporte_service


@pytest.fixture
def db(tmp_path, monkeypatch):
    monkeypatch.setattr(reporte_service, "_REPORTS_DIR", str(tmp_path))
    eng = create_engine("sqlite://")
    Base.metadata.create_all(eng)
    s = sessionmaker(bind=eng)()
    yield s
    s.close()


def _caso(db):
    c = caso_service.crear_caso(db, {
        "numero_causa": "EXP-9", "numero_oficio": "OF-9", "caratula": "",
        "juzgado_interviniente": "", "fiscalia_interviniente": None, "descripcion": None,
    }, creado_por="op")
    db.commit()
    return c


def test_exporta_html_con_hash_y_lo_audita(db):
    caso = _caso(db)
    db.add(Hallazgo(
        caso_id=caso.id, herramienta_origen="nmap", comando_ejecutado="nmap",
        cve_id="CVE-2011-2523", titulo="vsftpd backdoor", descripcion="d",
        cita_evidencia="21/tcp open ftp vsftpd 2.3.4", evidencia_cruda_hash="x",
        severidad=SeveridadHallazgo.CRITICA, confianza=ConfianzaHallazgo.CONFIRMADA,
        nvd_verificado=True, nvd_score=9.8,
    ))
    db.commit()

    res = reporte_service.exportar_informe(db, caso, formato="html")
    db.commit()

    assert res["formato"] == "html"
    assert len(res["hash_sha256"]) == 64
    html = open(res["ruta"], encoding="utf-8").read()
    assert "CRITICA" in html and "CVE-2011-2523" in html      # severidad del hallazgo, desde el CVSS
    assert "Nivel de Riesgo" not in html                     # no se hace una auditoria de seguridad
    assert f"Informe de procedimiento — Caso #{caso.id}" in html and "Pericial" not in html

    from app.models.auditoria import EventoAuditoria, TipoEvento
    ev = db.query(EventoAuditoria).filter(
        EventoAuditoria.tipo_evento == TipoEvento.INFORME_EXPORTADO).one()
    assert res["hash_sha256"] in ev.detalle_json


def test_pdf_cae_a_html_si_no_hay_motor(db):
    caso = _caso(db)
    res = reporte_service.exportar_informe(db, caso, formato="pdf")
    db.commit()
    assert res["formato"] in ("pdf", "html")  # html si weasyprint no esta instalado


def test_export_sigue_funcionando_si_falla_la_auditoria(db, monkeypatch):
    """Enum sin migrar: el INSERT del evento falla, pero el informe se genera igual."""
    caso = _caso(db)

    def boom(*a, **k):
        raise RuntimeError("invalid input value for enum tipoevento: INFORME_EXPORTADO")

    monkeypatch.setattr(reporte_service.auditoria_service, "registrar_evento", boom)

    res = reporte_service.exportar_informe(db, caso, formato="html")  # caso ABIERTO -> intenta auditar
    assert res["auditado"] is False
    assert len(res["hash_sha256"]) == 64
    assert "EXP-9" in open(res["ruta"], encoding="utf-8").read()
    # La sesion quedo utilizable (no envenenada): una consulta normal funciona.
    from app.models.caso import Caso
    assert db.query(Caso).count() == 1


def test_fechas_en_hora_local_y_hash_final_solo_cerrado(db):
    from datetime import datetime, timezone
    caso = _caso(db)
    caso.creado_en = datetime(2026, 12, 3, 21, 15, 2, 123456, tzinfo=timezone.utc)
    db.commit()
    html = reporte_service.construir_html(db, caso)
    assert "03/12/2026 18:15:02" in html and "123456" not in html          # UTC-3, sin microsegundos
    assert "Informe parcial" in html and "Hash final del caso" not in html
    caso_service.cerrar_caso(db, caso, "Fin del procedimiento", "op")
    db.commit()
    html = reporte_service.construir_html(db, caso)
    assert "Hash final del caso" in html and caso.hash_reporte_final in html and "Informe parcial" not in html


def test_cada_hallazgo_con_su_equipo_anexo_sin_descartadas_y_cadena_con_hora(db):
    from datetime import date
    from app.models.auditoria import TipoEvento
    from app.models.dispositivo import Dispositivo, EstadoDispositivo
    from app.models.orden import Orden
    from app.services import auditoria_service
    caso = _caso(db)
    orden = Orden(caso_id=caso.id, numero_orden="O", juez_firmante="J", alcance="A", imputado_identificacion="I",
                  fundamento="F", vigente_desde=date.today(), vigente_hasta=date.today())
    db.add(orden)
    db.flush()
    a = Dispositivo(orden_id=orden.id, identificador="192.168.1.2", mac="52:74:45:00:00:02", estado=EstadoDispositivo.OBJETIVO)
    b = Dispositivo(orden_id=orden.id, identificador="192.168.1.9", mac="52:74:45:00:00:09", estado=EstadoDispositivo.OBJETIVO)
    db.add_all([a, b])
    db.flush()

    def hallazgo(disp, titulo, confianza, cve=None):
        db.add(Hallazgo(caso_id=caso.id, dispositivo_id=disp.id, herramienta_origen="nmap", comando_ejecutado="nmap",
                        cve_id=cve, titulo=titulo, descripcion="d", cita_evidencia="22/tcp open ssh",
                        evidencia_cruda_hash="x", severidad=SeveridadHallazgo.MEDIA, confianza=confianza))
    hallazgo(a, "CVE en el equipo A", ConfianzaHallazgo.CONFIRMADA, "CVE-2018-15473")
    hallazgo(b, "Sugerencia en el equipo B", ConfianzaHallazgo.PROBABLE)
    hallazgo(b, "Sugerencia inventada", ConfianzaHallazgo.DESCARTADA)
    auditoria_service.registrar_evento(db, caso_id=caso.id, tipo_evento=TipoEvento.ACCION_AUTORIZADA,
                                       descripcion="Consulta a la NVD", actor_username="op", dispositivo_id=a.id,
                                       detalle={"consulta_nvd": True, "puerto": 22, "protocolo": "tcp",
                                                "producto": "OpenSSH", "version": "7.4", "termino": "OpenSSH",
                                                "total": 12, "registrados": ["CVE-2018-15473"] * 5,
                                                "incompleta": False})
    db.commit()
    html = reporte_service.construir_html(db, caso)
    evidencia = html.split("<h2>3.")[1].split("<h2>4.")[0]
    anexo = html.split("<h2>4.")[1].split("<h2>5.")[0]
    cadena = html.split("<h2>5.")[1]
    assert "<td>192.168.1.2</td>" in evidencia and "CVE en el equipo A" in evidencia
    assert "12 (se registran los 5 de mayor CVSS)" in evidencia and "<td>OpenSSH</td>" in evidencia
    assert "<td>192.168.1.9</td>" in anexo and "Sugerencia en el equipo B" in anexo
    assert "Sugerencia inventada" not in html and "además 1 sugerencia(s)" in anexo
    assert "<th>Momento</th>" in cadena

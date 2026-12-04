"""Pipeline de analisis: via determinista (NVD) + via LLM, sin red ni base de datos."""

from types import SimpleNamespace

import pytest

from app.models.hallazgo import ConfianzaHallazgo
from app.services import analisis_ia_service as svc
from app.services.cve_search_service import (
    ESTADO_NO_DISPONIBLE, ESTADO_VERIFICADO, CveEncontrado, ResultadoBusquedaCVE,
)

NMAP = (
    "Nmap scan report for 10.0.0.5\n"
    "PORT   STATE SERVICE VERSION\n"
    "21/tcp open  ftp     vsftpd 2.3.4\n"
    "22/tcp open  ssh     OpenSSH 4.7p1 Debian 8ubuntu1 (protocol 2.0)\n"
)


@pytest.fixture
def entorno(monkeypatch):
    guardados = []

    def fake_registrar(db, **kw):
        h = SimpleNamespace(**{k: kw[k] for k in (
            "cve_id", "titulo", "cita", "descripcion", "confianza", "nvd_verificado", "severidad")})
        h.cita_evidencia = h.cita
        guardados.append(h)
        return h

    monkeypatch.setattr(svc, "_registrar_hallazgo", fake_registrar)
    monkeypatch.setattr(svc.auditoria_service, "registrar_evento", lambda *a, **k: None)
    tool = SimpleNamespace(status="ok", output=NMAP, command=["nmap"], evidence_hash="h")
    return guardados, tool


def test_cpe_coincidente_queda_en_la_descripcion(monkeypatch, entorno):
    guardados, tool = entorno
    monkeypatch.setattr(svc, "buscar_cves_por_producto", lambda p, v: ResultadoBusquedaCVE(
        ESTADO_VERIFICADO,
        [CveEncontrado("CVE-2011-2523", "backdoor", 9.8, "CRITICAL",
                       cpe_coincidente="cpe:2.3:a:beasts:vsftpd:2.3.4 (versión exacta)")]
        if p == "vsftpd" else []))
    monkeypatch.setattr(svc, "proponer_hallazgos", lambda blob: ([], False))
    svc.analizar_evidencia(None, 1, "op", "nmap", tool)
    confirmada = [h for h in guardados if h.confianza == ConfianzaHallazgo.CONFIRMADA][0]
    assert "coincidencia CPE" in confirmada.descripcion and "vsftpd" in confirmada.descripcion


def test_llm_generico_no_duplica_puerto_ya_confirmado(monkeypatch, entorno):
    guardados, tool = entorno
    monkeypatch.setattr(svc, "buscar_cves_por_producto", lambda p, v: ResultadoBusquedaCVE(
        ESTADO_VERIFICADO,
        [CveEncontrado("CVE-2011-2523", "backdoor", 9.8, "CRITICAL")] if p == "vsftpd" else []))
    # El LLM propone un generico para el puerto 21 (ya confirmado) y otro para el 22.
    monkeypatch.setattr(svc, "proponer_hallazgos", lambda blob: ([
        {"titulo": "FTP expuesto", "descripcion": "d", "severidad_sugerida": "media",
         "cita_evidencia": "21/tcp open  ftp     vsftpd 2.3.4"},
        {"titulo": "SSH expuesto", "descripcion": "d", "severidad_sugerida": "baja",
         "cita_evidencia": "22/tcp open  ssh     OpenSSH 4.7p1 Debian 8ubuntu1 (protocol 2.0)"},
    ], False))
    svc.analizar_evidencia(None, 1, "op", "nmap", tool)
    titulos = [h.titulo for h in guardados]
    assert "FTP expuesto" not in titulos      # omitido: el 21 ya tiene CVE confirmado
    assert "SSH expuesto" in titulos          # conservado: el 22 no estaba confirmado


def test_cve_confirmado_sin_que_el_llm_lo_mencione(monkeypatch, entorno):
    guardados, tool = entorno
    monkeypatch.setattr(svc, "buscar_cves_por_producto", lambda p, v: ResultadoBusquedaCVE(
        ESTADO_VERIFICADO,
        [CveEncontrado("CVE-2011-2523", "backdoor", 9.8, "CRITICAL")] if p == "vsftpd" else []))
    monkeypatch.setattr(svc, "proponer_hallazgos", lambda blob: ([], False))

    res = svc.analizar_evidencia(None, 1, "op", "nmap", tool)
    assert len(res) == 1
    assert res[0].cve_id == "CVE-2011-2523"
    assert res[0].confianza == ConfianzaHallazgo.CONFIRMADA
    assert res[0].cita == "21/tcp open  ftp     vsftpd 2.3.4"


def test_cve_alucinado_por_el_llm_no_se_guarda_como_verificado(monkeypatch, entorno):
    guardados, tool = entorno
    monkeypatch.setattr(svc, "buscar_cves_por_producto", lambda p, v: ResultadoBusquedaCVE(ESTADO_VERIFICADO, []))
    monkeypatch.setattr(svc, "proponer_hallazgos", lambda blob: ([{
        "titulo": "x", "descripcion": "ver CVE-2099-9999", "severidad_sugerida": "alta",
        "cita_evidencia": "22/tcp open  ssh     OpenSSH 4.7p1 Debian 8ubuntu1 (protocol 2.0)",
        "cve_id": "CVE-2099-9999"}], False))
    monkeypatch.setattr(svc, "verificar_cve_en_nvd", lambda c: SimpleNamespace(
        existe=False, estado="no_existe", cvss_score=None, descripcion=""))

    res = svc.analizar_evidencia(None, 1, "op", "nmap", tool)
    assert res[0].confianza == ConfianzaHallazgo.PROBABLE and not res[0].nvd_verificado


def test_cita_inventada_se_descarta(monkeypatch, entorno):
    guardados, tool = entorno
    monkeypatch.setattr(svc, "buscar_cves_por_producto", lambda p, v: ResultadoBusquedaCVE(ESTADO_VERIFICADO, []))
    monkeypatch.setattr(svc, "proponer_hallazgos", lambda blob: ([{
        "titulo": "x", "descripcion": "d", "severidad_sugerida": "baja",
        "cita_evidencia": "3306/tcp open mysql MySQL 5.0.51a"}], False))
    assert svc.analizar_evidencia(None, 1, "op", "nmap", tool)[0].confianza == ConfianzaHallazgo.DESCARTADA


def test_nvd_caida_no_marca_nada_como_verificado(monkeypatch, entorno, capsys):
    guardados, tool = entorno
    monkeypatch.setattr(svc, "buscar_cves_por_producto",
                        lambda p, v: ResultadoBusquedaCVE(ESTADO_NO_DISPONIBLE, [], "503"))
    monkeypatch.setattr(svc, "proponer_hallazgos", lambda blob: ([], False))
    assert svc.analizar_evidencia(None, 1, "op", "nmap", tool) == []
    assert "NVD no respondio" in capsys.readouterr().out


def test_llm_caido_conserva_los_hallazgos_de_nvd(monkeypatch, entorno):
    guardados, tool = entorno
    monkeypatch.setattr(svc, "buscar_cves_por_producto", lambda p, v: ResultadoBusquedaCVE(
        ESTADO_VERIFICADO, [CveEncontrado("CVE-2011-2523", "d", 9.8, "CRITICAL")] if p == "vsftpd" else []))

    def caido(blob):
        raise ConnectionError("ollama off")

    monkeypatch.setattr(svc, "proponer_hallazgos", caido)
    assert len(svc.analizar_evidencia(None, 1, "op", "nmap", tool)) == 1


# ── Severidad, citas y CVE (correcciones del 30/11) ──────────────────
NMAP_PUERTOS_PARECIDOS = (
    "PORT     STATE SERVICE     VERSION\n"
    "21/tcp   open  ftp         vsftpd 2.3.4\n"
    "139/tcp  open  netbios-ssn Samba smbd 3.0.20-Debian\n"
    "445/tcp  open  netbios-ssn Samba smbd 3.0.20-Debian\n"
    "2121/tcp open  ftp         ProFTPD 1.3.1\n"
)


def _cves(mapa):
    return lambda p, v: ResultadoBusquedaCVE(ESTADO_VERIFICADO, mapa.get(p, []))


def test_severidad_de_un_cve_confirmado_sale_del_cvss(monkeypatch, entorno):
    """Un CVE de CVSS 9.8 es CRITICA (antes quedaba INFORMATIVA)."""
    from app.models.hallazgo import SeveridadHallazgo
    guardados, tool = entorno
    monkeypatch.setattr(svc, "buscar_cves_por_producto", _cves(
        {"vsftpd": [CveEncontrado("CVE-2011-2523", "backdoor", 9.8, "CRITICAL")]}))
    monkeypatch.setattr(svc, "proponer_hallazgos", lambda blob: ([], False))
    res = svc.analizar_evidencia(None, 1, "op", "nmap", tool)
    assert res[0].severidad == SeveridadHallazgo.CRITICA


@pytest.mark.parametrize("score,etiqueta,esperada", [
    (9.8, "CRITICAL", "critica"), (7.5, "HIGH", "alta"), (5.0, "MEDIUM", "media"),
    (2.1, "LOW", "baja"), (None, "HIGH", "alta"), (None, None, "media"),
])
def test_severidad_desde_nvd(score, etiqueta, esperada):
    assert svc.severidad_desde_nvd(score, etiqueta).value == esperada


def test_la_cita_es_la_linea_exacta_del_puerto(monkeypatch, entorno):
    """El CVE del puerto 2121 no toma la linea del 21 (antes se buscaba '21/tcp' en el texto)."""
    guardados, tool = entorno
    tool.output = NMAP_PUERTOS_PARECIDOS
    monkeypatch.setattr(svc, "buscar_cves_por_producto", _cves(
        {"ProFTPD": [CveEncontrado("CVE-2011-4130", "d", 9.0, "CRITICAL")]}))
    monkeypatch.setattr(svc, "proponer_hallazgos", lambda blob: ([], False))
    res = svc.analizar_evidencia(None, 1, "op", "nmap", tool)
    assert res[0].cita.startswith("2121/tcp")


def test_el_mismo_cve_en_dos_puertos_se_registra_una_vez(monkeypatch, entorno):
    guardados, tool = entorno
    tool.output = NMAP_PUERTOS_PARECIDOS
    monkeypatch.setattr(svc, "buscar_cves_por_producto", _cves(
        {"Samba smbd": [CveEncontrado("CVE-2007-2447", "d", 6.0, "MEDIUM")]}))
    monkeypatch.setattr(svc, "proponer_hallazgos", lambda blob: ([], False))
    res = svc.analizar_evidencia(None, 1, "op", "nmap", tool)
    assert [h.cve_id for h in res] == ["CVE-2007-2447"]


def test_la_sugerencia_del_2121_no_se_omite_por_el_21_confirmado(monkeypatch, entorno):
    guardados, tool = entorno
    tool.output = NMAP_PUERTOS_PARECIDOS
    monkeypatch.setattr(svc, "buscar_cves_por_producto", _cves(
        {"vsftpd": [CveEncontrado("CVE-2011-2523", "d", 9.8, "CRITICAL")]}))
    monkeypatch.setattr(svc, "proponer_hallazgos", lambda blob: ([
        {"titulo": "FTP anonimo", "descripcion": "d", "severidad_sugerida": "media",
         "cita_evidencia": "2121/tcp open  ftp         ProFTPD 1.3.1"},
    ], False))
    titulos = [h.titulo for h in svc.analizar_evidencia(None, 1, "op", "nmap", tool)]
    assert "FTP anonimo" in titulos


def test_un_cve_no_verificado_no_queda_en_el_hallazgo(monkeypatch, entorno):
    guardados, tool = entorno
    monkeypatch.setattr(svc, "buscar_cves_por_producto", lambda p, v: ResultadoBusquedaCVE(ESTADO_VERIFICADO, []))
    monkeypatch.setattr(svc, "proponer_hallazgos", lambda blob: ([{
        "titulo": "x", "descripcion": "d", "severidad_sugerida": "alta",
        "cita_evidencia": "22/tcp open  ssh     OpenSSH 4.7p1 Debian 8ubuntu1 (protocol 2.0)",
        "cve_id": "CVE-2099-9999"}], False))
    monkeypatch.setattr(svc, "verificar_cve_en_nvd", lambda c: SimpleNamespace(
        existe=False, estado="no_existe", cvss_score=None, severidad_nvd=None, descripcion=""))
    res = svc.analizar_evidencia(None, 1, "op", "nmap", tool)
    assert res[0].cve_id is None and res[0].confianza == ConfianzaHallazgo.PROBABLE


def test_nvd_caida_al_verificar_el_cve_del_modelo_se_avisa(monkeypatch, entorno, capsys):
    guardados, tool = entorno
    monkeypatch.setattr(svc, "buscar_cves_por_producto", lambda p, v: ResultadoBusquedaCVE(ESTADO_VERIFICADO, []))
    monkeypatch.setattr(svc, "proponer_hallazgos", lambda blob: ([{
        "titulo": "x", "descripcion": "d", "severidad_sugerida": "alta",
        "cita_evidencia": "22/tcp open  ssh     OpenSSH 4.7p1 Debian 8ubuntu1 (protocol 2.0)",
        "cve_id": "CVE-2008-5161"}], False))
    monkeypatch.setattr(svc, "verificar_cve_en_nvd", lambda c: SimpleNamespace(
        existe=False, estado=ESTADO_NO_DISPONIBLE, cvss_score=None, severidad_nvd=None, descripcion=""))
    res = svc.analizar_evidencia(None, 1, "op", "nmap", tool)
    assert res[0].confianza == ConfianzaHallazgo.PROBABLE and "NVD no disponible" in res[0].descripcion
    assert "no respondió" in capsys.readouterr().out


# ── El modelo sólo sugiere (anexo); tipos de evento; sin duplicados (03/12) ──
def test_cve_del_modelo_que_existe_en_la_nvd_queda_en_el_anexo(monkeypatch, entorno):
    """Existir en la NVD no prueba que afecte a esa versión: sigue siendo una sugerencia."""
    guardados, tool = entorno
    monkeypatch.setattr(svc, "buscar_cves_por_producto", lambda p, v: ResultadoBusquedaCVE(ESTADO_VERIFICADO, []))
    monkeypatch.setattr(svc, "proponer_hallazgos", lambda blob: ([{
        "titulo": "Log4Shell", "descripcion": "ver CVE-2021-44228 y CVE-2099-0001", "severidad_sugerida": "critica",
        "cita_evidencia": "22/tcp open  ssh     OpenSSH 4.7p1 Debian 8ubuntu1 (protocol 2.0)",
        "cve_id": "CVE-2021-44228"}], False))
    monkeypatch.setattr(svc, "verificar_cve_en_nvd", lambda c: SimpleNamespace(
        existe=True, estado=ESTADO_VERIFICADO, cvss_score=10.0, severidad_nvd="CRITICAL", descripcion="Apache Log4j2"))
    h, = svc.analizar_evidencia(None, 1, "op", "nmap", tool)
    assert h.confianza == ConfianzaHallazgo.PROBABLE and not h.nvd_verificado and h.cve_id == "CVE-2021-44228"
    assert "no se verificó que afecte a esta versión" in h.descripcion
    assert "CVE-2021-44228" in h.descripcion and "CVE-2099-0001" not in h.descripcion


def test_tipos_de_evento_del_analisis(monkeypatch, entorno):
    guardados, tool = entorno
    tipos = []
    monkeypatch.setattr(svc.auditoria_service, "registrar_evento", lambda db, **k: tipos.append(k["tipo_evento"].name))
    monkeypatch.setattr(svc, "buscar_cves_por_producto", lambda p, v: (
        ResultadoBusquedaCVE(ESTADO_VERIFICADO, [CveEncontrado("CVE-2011-2523", "d", 9.8, "CRITICAL")]) if p == "vsftpd"
        else ResultadoBusquedaCVE(ESTADO_NO_DISPONIBLE, [], "503")))
    monkeypatch.setattr(svc, "proponer_hallazgos", lambda blob: ([
        {"titulo": "SSH viejo", "descripcion": "d", "severidad_sugerida": "baja",
         "cita_evidencia": "22/tcp open  ssh     OpenSSH 4.7p1 Debian 8ubuntu1 (protocol 2.0)"},
        {"titulo": "Inventado", "descripcion": "d", "severidad_sugerida": "baja", "cita_evidencia": "8080/tcp open http"},
    ], False))
    svc.analizar_evidencia(None, 1, "op", "nmap", tool)
    assert tipos == ["ACCION_AUTORIZADA", "HALLAZGO_VALIDADO", "NVD_NO_DISPONIBLE", "ACCION_AUTORIZADA",
                     "HALLAZGO_IA_PROPUESTO", "HALLAZGO_DESCARTADO"]


def test_repetir_el_analisis_no_duplica_hallazgos():
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    import app.models  # noqa: F401
    from app.models.base import Base
    from app.models.hallazgo import Hallazgo
    from app.services import caso_service

    eng = create_engine("sqlite://")
    Base.metadata.create_all(eng)
    db = sessionmaker(bind=eng)()
    caso = caso_service.crear_caso(db, {"numero_causa": "EXP-A", "numero_oficio": "OF-A", "caratula": "",
                                        "juzgado_interviniente": "", "fiscalia_interviniente": None,
                                        "descripcion": None}, creado_por="secre")
    db.commit()
    tool = SimpleNamespace(status="ok", output=NMAP, command=["nmap"], evidence_hash="h" * 64)
    sugerencia = {"titulo": "SSH viejo", "descripcion": "d", "severidad_sugerida": "baja",
                  "cita_evidencia": "22/tcp open  ssh     OpenSSH 4.7p1 Debian 8ubuntu1 (protocol 2.0)"}
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(svc, "buscar_cves_por_producto", lambda p, v: ResultadoBusquedaCVE(
            ESTADO_VERIFICADO, [CveEncontrado("CVE-2011-2523", "d", 9.8, "CRITICAL")] if p == "vsftpd" else []))
        mp.setattr(svc, "proponer_hallazgos", lambda blob: ([sugerencia], False))
        primera = svc.analizar_evidencia(db, caso.id, "op", "nmap", tool)
        db.commit()
        segunda = svc.analizar_evidencia(db, caso.id, "op", "nmap", tool)   # reintento
        db.commit()
    assert len(primera) == 2 and segunda == []
    assert db.query(Hallazgo).filter_by(caso_id=caso.id).count() == 2
    db.close()


def test_titulo_largo_del_modelo_se_recorta_y_no_se_duplica():
    """En PostgreSQL un título de más de 256 caracteres hacía fallar la parte del modelo de todo el análisis."""
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    import app.models  # noqa: F401
    from app.models.base import Base
    from app.models.hallazgo import Hallazgo
    from app.services import caso_service

    eng = create_engine("sqlite://")
    Base.metadata.create_all(eng)
    db = sessionmaker(bind=eng)()
    caso = caso_service.crear_caso(db, {"numero_causa": "EXP-T", "numero_oficio": "OF-T", "caratula": "",
                                        "juzgado_interviniente": "", "fiscalia_interviniente": None,
                                        "descripcion": None}, creado_por="secre")
    db.commit()
    tool = SimpleNamespace(status="ok", output=NMAP, command=["nmap"], evidence_hash="h" * 64)
    largo = {"titulo": "T" * 300, "descripcion": "d", "severidad_sugerida": "baja",
             "cita_evidencia": "22/tcp open  ssh     OpenSSH 4.7p1 Debian 8ubuntu1 (protocol 2.0)"}
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(svc, "buscar_cves_por_producto", lambda p, v: ResultadoBusquedaCVE(ESTADO_VERIFICADO, []))
        mp.setattr(svc, "proponer_hallazgos", lambda blob: ([largo], False))
        h, = svc.analizar_evidencia(db, caso.id, "op", "nmap", tool)
        db.commit()
        assert svc.analizar_evidencia(db, caso.id, "op", "nmap", tool) == []     # reintento: no se duplica
    assert len(h.titulo) == 256 and h.titulo.endswith("…")
    assert db.query(Hallazgo).filter_by(caso_id=caso.id).count() == 1
    db.close()

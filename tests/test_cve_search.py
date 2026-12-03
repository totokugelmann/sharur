"""Cliente NVD: estados, reintentos ante 5xx y filtrado por version (cpeMatch)."""

import pytest
import requests

from app.services import cve_search_service as nvd


class _Resp:
    def __init__(self, status=200, data=None):
        self.status_code, self._data = status, data or {}

    def json(self):
        return self._data


def _cve(cve_id, criteria, score=9.8, **rango):
    return {"cve": {
        "id": cve_id,
        "descriptions": [{"lang": "en", "value": f"desc {cve_id}"}],
        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": score, "baseSeverity": "CRITICAL"}}]},
        "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": criteria, **rango}]}]}],
    }}


@pytest.fixture(autouse=True)
def _aislar(monkeypatch, tmp_path):
    monkeypatch.setattr(nvd, "_dormir", lambda s: None)
    monkeypatch.setattr(nvd, "_ultimo_request", 0.0)
    monkeypatch.setattr(nvd.settings, "NVD_CACHE_PATH", str(tmp_path / "cache.json"))


def test_version_exacta_y_rangos():
    exacta = {"criteria": "cpe:2.3:a:beasts:vsftpd:2.3.4:*:*:*:*:*:*:*"}
    assert nvd.version_afectada("2.3.4", exacta)
    assert not nvd.version_afectada("2.3.5", exacta)

    rango = {"criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", "versionEndExcluding": "5.0"}
    assert nvd.version_afectada("4.7p1", rango)
    assert not nvd.version_afectada("5.0", rango)
    assert not nvd.version_afectada("7.2p2", rango)


def test_busqueda_filtra_por_version(monkeypatch):
    data = {"vulnerabilities": [
        _cve("CVE-2011-2523", "cpe:2.3:a:beasts:vsftpd:2.3.4:*:*:*:*:*:*:*", 9.8),
        _cve("CVE-2099-0001", "cpe:2.3:a:beasts:vsftpd:3.0.3:*:*:*:*:*:*:*", 9.0),
    ]}
    monkeypatch.setattr(nvd.requests, "get", lambda *a, **k: _Resp(200, data))
    r = nvd.buscar_cves_por_producto("vsftpd", "2.3.4")
    assert r.estado == nvd.ESTADO_VERIFICADO
    assert [c.cve_id for c in r.cves] == ["CVE-2011-2523"]


def test_busqueda_con_nvd_caida_no_dice_que_no_hay_cves(monkeypatch):
    llamadas = []

    def get(*a, **k):
        llamadas.append(1)
        return _Resp(503)

    monkeypatch.setattr(nvd.requests, "get", get)
    r = nvd.buscar_cves_por_producto("vsftpd", "2.3.4")
    assert r.estado == nvd.ESTADO_NO_DISPONIBLE
    assert len(llamadas) > 1  # reintento ante 5xx


def test_verificar_cve_tres_estados(monkeypatch):
    monkeypatch.setattr(nvd.requests, "get", lambda *a, **k: _Resp(200, {"vulnerabilities": [
        _cve("CVE-2011-2523", "cpe:2.3:a:beasts:vsftpd:2.3.4:*:*:*:*:*:*:*")]}))
    ok = nvd.verificar_cve_en_nvd("CVE-2011-2523")
    assert ok.existe and ok.estado == nvd.ESTADO_VERIFICADO and ok.cvss_score == 9.8

    monkeypatch.setattr(nvd.requests, "get", lambda *a, **k: _Resp(200, {"vulnerabilities": []}))
    assert nvd.verificar_cve_en_nvd("CVE-2000-0001").estado == nvd.ESTADO_NO_EXISTE

    def caido(*a, **k):
        raise requests.ConnectionError("sin red")

    monkeypatch.setattr(nvd.requests, "get", caido)
    assert nvd.verificar_cve_en_nvd("CVE-2000-0002").estado == nvd.ESTADO_NO_DISPONIBLE


def test_cache_evita_repetir_la_consulta(monkeypatch):
    n = []

    def get(*a, **k):
        n.append(1)
        return _Resp(200, {"vulnerabilities": []})

    monkeypatch.setattr(nvd.requests, "get", get)
    nvd.buscar_cves_por_producto("vsftpd", "2.3.4")
    nvd.buscar_cves_por_producto("vsftpd", "2.3.4")
    assert len(n) == 1


def test_descripcion_cpe_marca_rango_sin_cota_inferior():
    sin_piso = {"criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
                "versionEndExcluding": "2.4.63"}
    txt = nvd.describir_coincidencia_cpe(sin_piso)
    assert "SIN COTA INFERIOR" in txt and "< 2.4.63" in txt

    con_piso = {"criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
                "versionStartIncluding": "4.0", "versionEndExcluding": "7.2"}
    txt2 = nvd.describir_coincidencia_cpe(con_piso)
    assert "SIN COTA INFERIOR" not in txt2 and ">= 4.0" in txt2

    exacta = {"criteria": "cpe:2.3:a:beasts:vsftpd:2.3.4:*:*:*:*:*:*:*"}
    assert "versión exacta 2.3.4" in nvd.describir_coincidencia_cpe(exacta)


def test_busqueda_adjunta_el_cpe_coincidente(monkeypatch):
    data = {"vulnerabilities": [
        _cve("CVE-2011-2523", "cpe:2.3:a:beasts:vsftpd:2.3.4:*:*:*:*:*:*:*", 9.8)]}
    monkeypatch.setattr(nvd.requests, "get", lambda *a, **k: _Resp(200, data))
    r = nvd.buscar_cves_por_producto("vsftpd", "2.3.4")
    assert r.cves[0].cpe_coincidente and "vsftpd" in r.cves[0].cpe_coincidente


def test_error_local_de_tls_cuenta_como_nvd_no_disponible_sin_reintentar(monkeypatch):
    """Un archivo de CA inexistente levanta OSError (no RequestException): antes cortaba todo el análisis."""
    llamadas = []

    def get(*a, **k):
        llamadas.append(1)
        raise OSError("Could not find a suitable TLS CA certificate bundle, invalid path: /no/existe.crt")
    monkeypatch.setattr(nvd.requests, "get", get)
    res = nvd.buscar_cves_por_producto("OpenSSH", "8.9p1")
    assert res.estado == nvd.ESTADO_NO_DISPONIBLE and "error local" in res.error
    assert len(llamadas) == 1


# ── El producto tiene que coincidir, no sólo el fabricante (04/12) ──
def _datos(criteria, **rango):
    return {"configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": criteria, **rango}]}]}]}


@pytest.mark.parametrize("criteria, rango, producto, version, coincide", [
    ("cpe:2.3:a:apache:tomcat:*:*:*:*:*:*:*:*", {"versionEndExcluding": "9.0.50"}, "Apache httpd", "2.4.41", False),
    ("cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*", {"versionEndExcluding": "2.4.42"}, "Apache httpd", "2.4.41", True),
    ("cpe:2.3:o:microsoft:windows_10:*:*:*:*:*:*:*:*", {"versionEndExcluding": "10.0.19041"}, "Microsoft IIS httpd", "10.0", False),
    ("cpe:2.3:a:microsoft:internet_information_services:10.0:*:*:*:*:*:*:*", {}, "Microsoft IIS httpd", "10.0", True),
    ("cpe:2.3:a:samba:samba:*:*:*:*:*:*:*:*", {"versionEndExcluding": "3.0.25"}, "Samba smbd", "3.0.20-Debian", True),
    ("cpe:2.3:a:samba:distcc:*:*:*:*:*:*:*:*", {"versionEndExcluding": "4.0"}, "Samba smbd", "3.0.20-Debian", False),
    ("cpe:2.3:a:palletsprojects:werkzeug:*:*:*:*:*:*:*:*", {"versionEndExcluding": "2.0"}, "Werkzeug httpd", "1.0.1", True),
    ("cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", {"versionEndExcluding": "5.0"}, "OpenSSH", "4.7p1", True),
])
def test_el_fabricante_solo_no_alcanza(criteria, rango, producto, version, coincide):
    assert (nvd._cpe_coincidente(_datos(criteria, **rango), producto, version) is not None) is coincide


def test_se_busca_con_el_nombre_de_la_nvd_y_se_informa_el_total(monkeypatch):
    pedidos = []
    cves = [_cve(f"CVE-2020-{n:04d}", "cpe:2.3:a:apache:http_server:2.4.41:*:*:*:*:*:*:*", float(n)) for n in range(1, 8)]
    monkeypatch.setattr(nvd, "_consultar_nvd", lambda params, *a: pedidos.append(params) or (
        {"totalResults": 7, "vulnerabilities": cves}, None))
    r = nvd.buscar_cves_por_producto("Apache httpd", "2.4.41")
    assert pedidos[0]["keywordSearch"] == "Apache HTTP Server" and r.termino == "Apache HTTP Server"
    assert r.total == 7 and len(r.cves) == 5 and r.cves[0].cve_id == "CVE-2020-0007" and not r.incompleta
    assert nvd.equivalencia("Microsoft SQL Server 2019")[0] == "Microsoft SQL Server"
    assert nvd.equivalencia("Werkzeug httpd") == ("Werkzeug httpd", None)

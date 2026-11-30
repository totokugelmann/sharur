"""
Sharur SAIC - app/services/llm_service.py
"""

import json
import re
from typing import Any, Dict, List, Optional
import requests

from app.core.config import get_settings
from app.core.logging import logger

settings = get_settings()

SYSTEM_PROMPT = """
Sos un analista forense de ciberseguridad. 
Tu tarea es leer la evidencia de Nmap y proponer hallazgos (CVEs o problemas).
REGLA 1: Solo podes proponer un hallazgo si copias textualmente una cita de la evidencia.
REGLA 2: Sé conciso. Cada descripción debe tener MÁXIMO 25 PALABRAS.
REGLA 3: NO inventes ni recuerdes CVEs. El sistema se encarga de buscar los CVEs exactos en la base de datos del NVD. Limitate a describir el problema o la configuración insegura.
REGLA 4: Copia la cita exactamente como aparece. No inventes prefijos como "|_" si no están en la línea original.
/no_think
"""

PROMPT_TRIAGE = """
Sos un perito informático. Tu tarea es adivinar qué tipo de dispositivo es
basándote en el fabricante (Vendor), la dirección MAC y los puertos abiertos.
Reglas:
1. Si ves el puerto 62078, es un dispositivo Apple (iPhone/iPad).
2. Si ves puertos 8008, 8009 o 1900, es un Chromecast o Android TV.
3. Si el fabricante dice "Apple", es un dispositivo Apple.
4. Si el fabricante dice "Samsung", "LG", "Sony", es una Smart TV.
5. Si la MAC es aleatoria (ej. el segundo caracter es 2, 6, A o E), es un dispositivo móvil moderno (smartphone, tablet) con privacidad activada.
6. REGLA DE ORO: Si el apartado "Puertos" dice "Ninguno" Y el fabricante es desconocido (Unknown), DEBES responder "Indeterminado" con confianza "baja". NO adivines.
Responde ÚNICAMENTE en este formato JSON:
{
  "tipo": "string (ej. iPhone, Smart TV, Router, PC, Smartphone, Indeterminado)",
  "confianza": "alta|media|baja",
  "razon": "string explicando qué regla aplicaste"
}
/no_think
"""

def ask_ollama(evidence_blob: str) -> Optional[Dict[str, Any]]:
    schema = {
        "type": "object",
        "properties": {
            "hallazgos": {
                "type": "array",
                "maxItems": 30,
                "items": {
                    "type": "object",
                    "properties": {
                        "titulo": {"type": "string"},
                        "cve_id": {"type": "string"},
                        "descripcion": {"type": "string"},
                        "cita_evidencia": {"type": "string"},
                        "severidad_sugerida": {"type": "string", "enum": ["critica", "alta", "media", "baja", "informativa"]}
                    },
                    "required": ["titulo", "descripcion", "cita_evidencia", "severidad_sugerida"]
                }
            }
        },
        "required": ["hallazgos"]
    }

    payload = {
        "model": settings.OLLAMA_MODEL,
        "messages": [{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": evidence_blob}],
        "stream": False, "think": False, "format": schema,
        "options": {"num_ctx": 8192, "num_predict": 4000, "temperature": 0.1}
    }

    try:
        resp = requests.post(settings.OLLAMA_URL, json=payload, timeout=settings.OLLAMA_TIMEOUT)
        resp.raise_for_status()
    except requests.RequestException as exc:
        logger.error("Fallo consultando Ollama: %s", exc)
        raise ConnectionError(f"El modelo local falló o no respondió en {settings.OLLAMA_TIMEOUT}s: {exc}")

    return resp.json()


def clasificar_dispositivo(mac: str, vendor: str, senales: str) -> Dict[str, Any]:
    evidence_blob = f"FABRICANTE (Vendor): {vendor}\nMAC: {mac}\nSEÑALES (Puertos):\n{senales}"
    
    schema = {
        "type": "object",
        "properties": {
            "tipo": {"type": "string"},
            "confianza": {"type": "string", "enum": ["alta", "media", "baja"]},
            "razon": {"type": "string"}
        },
        "required": ["tipo", "confianza", "razon"]
    }

    payload = {
        "model": settings.OLLAMA_MODEL,
        "messages": [{"role": "system", "content": PROMPT_TRIAGE}, {"role": "user", "content": evidence_blob}],
        "stream": False, "think": False, "format": schema,
        "options": {"num_ctx": 2048, "num_predict": 200, "temperature": 0.1}
    }

    try:
        resp = requests.post(settings.OLLAMA_URL, json=payload, timeout=60)
        resp.raise_for_status()
        data = resp.json()
        contenido = data.get("message", {}).get("content", "{}")
        
        contenido = re.sub(r"```(?:json)?(.*?)```", r"\1", contenido, flags=re.DOTALL)
        match = re.search(r"\{.*\}", contenido, re.DOTALL)
        return json.loads(match.group(0)) if match else {}
    except Exception as e:
        logger.warning(f"IA falló al clasificar dispositivo {mac}: {e}")
        return {"tipo": "Indeterminado", "confianza": "baja", "razon": "El modelo local no respondió o no pudo analizarlo."}


def normalize_whitespace(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()

def _norm_linea(s: str) -> str:
    s = re.sub(r"^[\s|_]+", "", s)
    return re.sub(r"\s+", " ", s).strip().lower()

def _norm_texto(texto: str) -> str:
    lineas = [_norm_linea(l) for l in texto.splitlines() if l.strip()]
    return " ".join(lineas)

def find_quote_source(quote: str, evidence_blob: str) -> bool:
    if not quote or not quote.strip(): 
        return False
    c = _norm_texto(quote.strip().strip('"').rstrip("."))
    if len(c) < 12: 
        return False
    e = _norm_texto(evidence_blob)
    return c in e

def build_evidence_blob(tool_name: str, tool_output: str) -> str:
    return f"HERRAMIENTA: {tool_name}\nSALIDA:\n{tool_output}\n"

def rescatar_hallazgos(texto: str) -> tuple[List[Dict[str, Any]], bool]:
    if not texto: return [], False
    texto = re.sub(r"<think>.*?</think>", "", texto, flags=re.DOTALL)
    texto = re.sub(r"```(?:json)?(.*?)```", r"\1", texto, flags=re.DOTALL)
    try:
        data = json.loads(texto)
        return data.get("hallazgos", []), False
    except json.JSONDecodeError:
        pass
    clave = texto.find('"hallazgos"')
    ini = texto.find("[", clave) if clave != -1 else -1
    if ini == -1: return [], True
    dec = json.JSONDecoder()
    pos = ini + 1
    items = []
    sep = re.compile(r"\s*,?\s*")
    while True:
        pos = sep.match(texto, pos).end()
        if pos >= len(texto) or texto[pos] != "{": break
        try:
            obj, pos = dec.raw_decode(texto, pos)
        except json.JSONDecodeError: break
        items.append(obj)
    return items, True

def proponer_hallazgos(evidence_blob: str) -> tuple[List[Dict[str, Any]], bool]:
    data = ask_ollama(evidence_blob)
    if not data: return [], False
    respuesta_cruda = data.get("message", {}).get("content", "")
    return rescatar_hallazgos(respuesta_cruda)

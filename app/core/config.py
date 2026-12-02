"""
Sharur SAIC - app/core/config.py

Configuracion central de la aplicacion.
Todos los parametros sensibles o dependientes de entorno se cargan
desde variables de entorno (.env en desarrollo, secretos en
produccion). Nada de credenciales hardcodeadas.
"""

from functools import lru_cache
from typing import List

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8")

    # ── Identidad de la aplicacion ──────────────────────────────
    APP_NAME: str = "Sharur SAIC"
    APP_ENV: str = "development"  # development | staging | production
    APP_VERSION: str = "2.0.0"

    # ── Base de datos ────────────────────────────────────────────
    # Hace match con las credenciales del script scripts/init_db.sql
    DATABASE_URL: str = "postgresql+psycopg2://sharur_user:sharur_pass@localhost:5432/sharur_db"

    # ── Hora oficial ─────────────────────────────────────────────
    # La hora sale del servidor de base de datos (app/core/reloj.py); esta
    # zona sólo define qué día es "hoy" para la vigencia de las órdenes.
    ZONA_HORARIA: str = "America/Argentina/Buenos_Aires"

    # ── Interfaz web (sharur_web.py) ─────────────────────────────
    # 127.0.0.1: sólo desde la notebook. 0.0.0.0: también desde la red
    # local; en ese caso exige HTTPS (certificado y clave).
    WEB_HOST: str = "127.0.0.1"
    WEB_PUERTO: int = 8443
    WEB_CERTIFICADO: str = ""
    WEB_CLAVE_CERTIFICADO: str = ""
    # Redes desde las que se acepta una conexión, separadas por coma. Durante
    # un procedimiento por VPN, la red del imputado NO tiene que estar acá.
    WEB_REDES_PERMITIDAS: str = "127.0.0.1/32,::1/128"
    # Firma de la cookie de sesión. Vacía: se genera al iniciar (las sesiones
    # se pierden cada vez que se reinicia la web).
    WEB_SECRET_KEY: str = ""
    WEB_INACTIVIDAD_MINUTOS: int = 30
    # Terminal para la consola libre. Vacío: se busca una instalada.
    WEB_TERMINAL: str = ""

    # ── Roles (Para la futura gestión de usuarios) ───────────────
    ROLE_ADMIN: str = "admin"
    ROLE_OPERADOR: str = "operador"

    # ── LLM local (Ollama) para analisis evidence-first ─────────
    OLLAMA_URL: str = "http://localhost:11434/api/chat"
    OLLAMA_MODEL: str = "sharur-qwen"
    OLLAMA_TIMEOUT: int = 1800

    # ── Fuente autoritativa de CVEs (NVD) ────────────────────────
    NVD_API_URL: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    NVD_API_KEY: str = ""  # opcional, mejora rate limit
    NVD_CACHE_PATH: str = "logs/nvd_cache.json"
    NVD_CACHE_TTL_HORAS: int = 24

    # ── Almacenamiento de reportes / evidencia ───────────────────
    EVIDENCE_STORAGE_DIR: str = "./evidence_storage"
    REPORTS_DIR: str = "./reports"

    # ── Logging ───────────────────────────────────────────────────
    LOG_LEVEL: str = "INFO"
    LOG_DIR: str = "./logs"

    # ── Consola Interactiva (Lista Negra) ────────────────────────
    # Comandos destructivos prohibidos en la consola
    CONSOLE_BANNED_BINARIES: List[str] = [
        "rm", "mv", "dd", "mkfs", "shred", "wipe", 
        "shutdown", "reboot", "halt", "poweroff", "init"
    ]
    
    # Patrones regex prohibidos para evitar inyecciones de shell
    CONSOLE_BANNED_PATTERNS: List[str] = [
        r"\brm\b", r"\bdd\b", r"\bmkfs\b", r"\bshutdown\b", r"\breboot\b",
        r">", r">>", r"\|", r"&&", r"\$\(.*\)", r"`.*`"
    ]

@lru_cache
def get_settings() -> Settings:
    return Settings()

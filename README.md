# Kestrel · CIJ

## 1. Identificación

| | |
|---|---|
| **Proyecto** | Kestrel — gestión y auditoría de intervenciones técnicas sobre evidencia digital para el Cuerpo de Investigaciones Judiciales (CIJ) del Poder Judicial de Misiones |
| **Autor** | Kugelmann, Tomás Ezequiel |
| **Carrera** | Ingeniería en Sistemas de Información · Universidad de la Cuenca del Plata |
| **Trabajo** | Proyecto Final de Grado · Proyecto Integrador Final |
| **Etiqueta** | `v3.0.0` — interfaz web con tres roles, orden judicial, gating, triage, migraciones, consola con registro completo y verificación de la evidencia |
| **Manual de despliegue** | [`MANUAL.md`](MANUAL.md) — instalación y verificación en una máquina limpia |
| **Guía de la web** | [`docs/WEB.md`](docs/WEB.md) — acceso desde la red, procedimiento y uso por rol |

Hasta noviembre de 2026 el sistema se llamó **Sharur** y el organismo, Secretaría de Apoyo para Investigaciones Complejas (SAIC). El cambio de nombre alcanza a la interfaz y a la documentación: los nombres internos (`sharur_web.py`, `sharur_consola.py`, la base `sharur_db`, el modelo `sharur-qwen`) y el del repositorio se conservan.

---

## 2. Qué hace este sistema

Kestrel registra cada acción de una intervención técnica autorizada por un juez en una **cadena de auditoría con hash SHA-256 encadenado**, sobre PostgreSQL. Modificar o borrar un evento pasado rompe el encadenado de los posteriores, y la verificación lo detecta. Al cerrar el caso se sella un **hash final**, que se comunica al juzgado por oficio: así una reescritura completa de la cadena por quien administra la base también se detecta.

El sistema es una **aplicación web local** que corre en la notebook del laboratorio (`sharur_web.py`) y se usa desde el navegador. Separa funciones entre tres roles:

- **Administrador:** da de alta y de baja a los usuarios. No opera casos.
- **Secretario:** carga el caso, la orden judicial y el operador asignado, en una sola transacción; verifica la cadena y descarga los informes. No opera.
- **Operador:** ve sólo los casos que tiene asignados y los recorre en etapas.

Lo que hace el operador, en orden:

1. **Red de trabajo y triage.** Elige la interfaz de la red en la que trabaja (queda en la cadena) y detecta los equipos con `arp-scan` y `nmap`. Un triage por reglas fijas propone una clasificación orientativa; el operador decide cuáles son **objetivo** y cuáles se descartan, con motivo. Si una IP conocida aparece con otra MAC, el equipo vuelve a pendiente.
2. **Objetivos: escaneo y análisis.** `nmap` con detección de servicios y versiones. Un parser extrae producto y versión, y la NVD confirma cada CVE por producto y rango de versiones: **sólo eso es evidencia**. El modelo local, si está instalado, agrega sugerencias que quedan «probables» en un anexo que las declara como no evidencia.
3. **Consola libre.** Una terminal en la notebook, con contraseña del operador, objetivo tomado del triage, lista negra de binarios destructivos y de patrones de inyección, y rechazo de toda IP fuera de los objetivos. Cada comando, su salida y cada rechazo quedan en la cadena.
4. **Cierre.** Con motivo; no se puede cerrar con un trabajo en curso o una consola abierta. Sella el hash final y genera el **informe de procedimiento** (HTML, o PDF si está `weasyprint`).

Antes de cada acción, el **gating** comprueba el rol, que el operador sea el asignado y esté activo, la vigencia de la orden según la fecha del servidor y que el equipo esté declarado objetivo; cada rechazo queda en la cadena. La salida de cada herramienta se guarda en `evidence_storage/caso_N/` con su SHA-256 en el evento, y la página de verificación recalcula la cadena, el hash final y cada archivo de evidencia.

Lo único que el proyecto deja sin resolver es la **conexión con los prestadores de Internet (ISP)**, de la que depende identificar a distancia la red del dispositivo: hoy el operador trabaja sobre la red a la que está conectada la notebook.

---

## 3. Entorno y dependencias

Kestrel corre en distribuciones Linux basadas en Debian (Debian, Ubuntu, Kali). Se probó en Kali Linux rolling y en Ubuntu 24.04. Las herramientas base —**Python 3.12 o superior** (probado con 3.12 y 3.13), **Git 2.x** y **PostgreSQL 14 o superior** (probado con 16)— no se dan por supuestas: su instalación es la sección 2 de `MANUAL.md`.

Las dependencias de Python se instalan desde `requirements.txt`, con versión exacta: FastAPI 0.163.1, Starlette 1.10.0, Uvicorn 0.54.0, Jinja2 3.1.6, python-multipart 0.0.33 e itsdangerous 2.2.0 (interfaz web); SQLAlchemy 2.1.8 y Alembic 1.19.1 (persistencia y migraciones); psycopg2-binary 2.9.13, bcrypt 5.0.0, pydantic 2.14.3, pydantic-settings 2.16.3, python-dotenv 1.2.4 y requests 2.34.2; y pytest 9.2.0 con httpx2 2.16.2 para las pruebas.

**Herramientas de sistema:** `nmap` y `arp-scan`. La web no corre como root: `scripts/web/permisos_herramientas.sh` les da, una sola vez, las capacidades de red que necesitan. La consola libre necesita una sesión gráfica y un emulador de terminal en la notebook.

**Modelo de inteligencia artificial local (opcional).** [Ollama](https://ollama.com) con el modelo `sharur-qwen` (Modelfile del repositorio, sobre `huihui_ai/qwen3.5-abliterated:4b`). No hace falta para nada más que las sugerencias del anexo: sin él, el análisis informa lo que la NVD verifica. Necesita unos 8 GB de RAM y demora entre 1 y 10 minutos por análisis en CPU.

**Informe en PDF (opcional).** El informe se genera siempre en HTML; con `weasyprint` y sus librerías de sistema se genera también en PDF.

---

## 4. Instalación y ejecución

El procedimiento completo, probado en una máquina limpia, está en **[`MANUAL.md`](MANUAL.md)**: requisitos (sección 2), configuración (sección 4), base de datos y migraciones (sección 5), dependencias, modelo de IA y arranque (sección 6), usuarios (sección 7), recorrido de verificación (sección 8), pruebas (sección 9) y problemas frecuentes (sección 10). El acceso desde la red institucional y el uso durante un procedimiento están en **[`docs/WEB.md`](docs/WEB.md)**.

Inicio rápido, para quien ya tiene PostgreSQL, nmap y arp-scan:

```bash
git clone https://github.com/totokugelmann/sharur.git && cd sharur
sudo -u postgres psql -f scripts/init_db.sql
cp .env.example .env            # y completar WEB_SECRET_KEY (MANUAL.md, sección 4)
python3 -m venv venv && source venv/bin/activate && pip install -r requirements.txt
python scripts/crear_esquema.py
python scripts/crear_admin.py
sudo scripts/web/permisos_herramientas.sh
python sharur_web.py            # y en el navegador: http://127.0.0.1:8443
```

El `.env.example` apunta a la base que crea `scripts/init_db.sql`; el `.env` real no se versiona. Para actualizar una instalación existente se usa `alembic upgrade head`: la web no arranca si la base no está en la última migración.

---

## 5. Limitaciones conocidas y alcance pericial

Kestrel es una herramienta de **asistencia** al perito, no un sustituto de su criterio. Estas limitaciones deben tenerse presentes al redactar el acta de procedimiento.

**1. Qué protege la cadena.** La cadena detecta la alteración o el borrado parcial de un evento y el trigger impide que la aplicación modifique o borre eventos. No protege frente a quien administra la base: puede desactivar el trigger y recalcular la cadena entera. Contra eso, el hash final se comunica al juzgado por oficio al cerrar el caso. Mientras el caso está abierto no hay anclaje externo: el borrado del último evento se detecta recién al cierre.
*Acción del perito:* incluir el hash final en el oficio de cada caso cerrado.

**2. Falsos positivos en la NVD.** Un CVE se informa como evidencia sólo si la NVD lo vincula al mismo producto y a un rango de versiones que incluye la detectada. Aun así, un rango mal delimitado en la NVD puede asociar un CVE a una versión que no lo tiene.
*Acción del perito:* verificar el CVE y su fecha de publicación antes de afirmar que afecta al equipo.

**3. El modelo local es orientativo.** Sus sugerencias nunca son evidencia: quedan «probables» en un anexo, y las que citan algo que no está en la salida de nmap se descartan. Puede omitir vulnerabilidades que existen. Es una variante de terceros de Qwen3.5 4B sin entrenamiento de rechazo; para reproducir una sugerencia hace falta el mismo modelo (`ollama list` muestra su identificador).
*Acción del perito:* no incorporar al acta lo que sólo sugiere el modelo.

**4. La consola registra, no contiene.** La lista negra y la validación del objetivo no alcanzan a un nombre de host, a una dirección IPv6 ni a un intérprete (`bash -c`, `python3 -c`). Lo que la consola garantiza es que cada comando, su salida y cada rechazo quedan en la cadena.

**5. Red de trabajo.** En redes inalámbricas con aislamiento de clientes (*AP Isolation*) y por túneles de capa 3 (WireGuard, OpenVPN TUN, IPsec), `arp-scan` no ve los equipos; Kestrel no deja usar un túnel de capa 3 para la detección. La conexión a distancia con la red del imputado depende del ISP y no está resuelta.
*Acción del perito:* documentar en el acta si la topología impidió el descubrimiento completo.

**6. Archivos extraídos por la consola.** Si el operador copia un archivo del equipo intervenido con un comando de la consola, queda registrado el comando y su salida, no el archivo como evidencia con su propio hash.
*Acción del perito:* aplicar `sha256sum` al archivo y documentarlo en el acta.

**7. Hardware.** El análisis con el modelo corre en CPU y puede demorar entre 1 y 10 minutos según el tamaño del escaneo.

---

## 6. Estado del canal de construcción

El canal de integración continua (`.github/workflows/ci.yml`) corre en GitHub Actions ante cada push a cualquier rama y cada etiqueta `v*`, con Python 3.12 y 3.13: instala las dependencias y ejecuta la batería de pruebas (209 aprobadas; las 3 que necesitan un PostgreSQL real se omiten en el canal y se corren con `SHARUR_TEST_PG_URL`, ver `MANUAL.md`, sección 9).

El registro de corridas, con su resultado y fecha, está en la pestaña **Actions** del repositorio:
https://github.com/totokugelmann/sharur/actions

---

## 7. Declaración de herramientas auxiliares (inteligencia artificial)

La misma declaración figura en `MANUAL.md` (sección 11) y en la Bitácora Individual del autor.

| Herramienta | Función | Pieza (commit) | Fecha | Verificación posterior del autor |
|---|---|---|---|---|
| DeepSeek | Ayuda puntual en partes del código | sin commits identificables | septiembre de 2026 | Revisión del código antes de integrarlo |
| Claude (Anthropic) | Canal de integración continua, pruebas de la cadena y `pytest.ini` | 9b8d5ba | 02/10/2026 | `pytest` local 5/5 y corrida exitosa en GitHub Actions |
| Claude (Anthropic) | README de la versión v1 | 6102e4b | 02/10/2026 | Clonado y recorrido en máquina virtual |
| Claude Code (Claude Opus 4.8) | Búsqueda de CVE por producto y versión, riesgo global, exportación del informe y limpieza | 8462e9e | 14/11/2026 | Batería de pruebas y recorrido manual del análisis |
| Claude Code (Claude Opus 4.8) | Registro del CPE coincidente; opción «Volver» del informe; corrección de la exportación | 02bd4ca, 24fe6bc, 7e7c78d | 14/11/2026 | Batería de pruebas y exportación manual del informe |
| Claude Code (Claude Opus 4.8) | Interfaz de consola con rich y corrección del menú de exportación | ada8a12 | 15/11/2026 | 51/51 pruebas y recorrido completo en consola |
| Claude Code (Claude Opus 4.8) | README de la v2.0 (limitaciones y alcance pericial) | 04bbd87 | 15/11/2026 | Lectura completa y recorrido de la instalación |
| Claude (Anthropic) | `MANUAL.md`, la declaración del README y las versiones fijadas (v2.0.1) | e384d70 | 15/11/2026 | Recorrido completo del manual en máquina limpia |
| Claude (Anthropic) y DeepSeek | Asistencia en parte de los commits de la iteración 4 hechos por el autor: Alembic, usuarios y roles, orden con operador único, triage, gating por dispositivo e informe al cierre | 14a341f a 7f9f07b | 27 a 30/11/2026 | Batería de pruebas local y en el canal |
| Claude Code (Claude Opus 5.5) | Triage por reglas, severidad desde el CVSS, alta del caso en una transacción, bloqueo por caso y hora del servidor, esquema desde cero e interfaz web para los tres roles | 7316154, ff70b0e, b3f2ab1, aaa2223, d563d4e, 68664da, 8f1144d, 14a952d | 02/12/2026 | Batería de pruebas local y en el canal antes de fusionar |
| Claude Code (Claude Opus 5.5) | Consola con los objetivos del triage y evidencia verificable, cadena sellada al cierre, evidencia de arp-scan y nmap, verificación de archivos, informe de procedimiento, coincidencia por producto en la NVD, canal en todas las ramas y limpieza | 1b4d77c, 3508310, b83be6e, d20d0fe, 80a8eae, 4483145, ba37114, 2b4c423, 6f6ad9e, b6d8dd5, 5527233, 14aceb7, 537d2e8, 2f96e4b, cec3bb2, 3cb60a1, 3596794 | 03/12/2026 | Batería de pruebas local y en el canal antes de fusionar |
| Claude Code (Claude Opus 5.5) | Control de migraciones al arrancar, límites de longitud y cambio de nombre de la interfaz a Kestrel | 943042a, eeede21, f2363d5 | 04/12/2026 | Batería de pruebas local y en el canal antes de fusionar |
| Claude Code (Claude Opus 5.5) | Este README, `MANUAL.md` y `docs/WEB.md` de la v3.0.0 | etiqueta v3.0.0 | 05/12/2026 | Lectura del autor antes de fusionar |

Los commits de Claude Code se generaron como parches que el autor revisó, probó y aplicó. Diez de los del 02 y 03/12 (b3f2ab1, aaa2223, d563d4e, 14a952d, 1b4d77c, 3508310, 4483145, ba37114, 2b4c423 y 6f6ad9e) perdieron la línea «Co-Authored-By» al aplicarse; esta tabla los declara igual. Los commits del 27 al 30/11 no llevan esa línea, por lo que la asistencia no puede atribuirse commit por commit.

Ninguna herramienta auxiliar se empleó sobre datos de causas judiciales reales: todas las pruebas se ejecutan sobre datos sintéticos.

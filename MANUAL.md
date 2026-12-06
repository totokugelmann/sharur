# Manual de despliegue · Kestrel v3.0.0

Proyecto Final de Grado · Universidad de la Cuenca del Plata · Ingeniería en Sistemas de Información

Autor: Kugelmann, Tomás Ezequiel · Repositorio: https://github.com/totokugelmann/sharur

Este manual permite que una persona que no participó del desarrollo instale Kestrel en una máquina limpia y verifique que funciona, siguiendo los pasos en orden y sin suplir ninguno. Cada bloque de comandos se copia tal cual. Los comandos son para distribuciones basadas en Debian (sección 2). El acceso desde otras PCs de la red y el uso durante un procedimiento real están en [`docs/WEB.md`](docs/WEB.md).

---

## 1. Propósito y versión

Kestrel es un sistema web local para el Cuerpo de Investigaciones Judiciales (CIJ) del Poder Judicial de Misiones. Registra cada acción de una intervención técnica autorizada en una cadena de auditoría con hash SHA-256 encadenado, separa a quien carga la orden judicial de quien actúa y valida cada acción contra esa orden. Hasta noviembre de 2026 se llamó Sharur: los nombres internos (`sharur_web.py`, la base `sharur_db`, el modelo `sharur-qwen`) se conservan.

**Versión:** etiqueta `v3.0.0` (diciembre de 2026).

**Alcance de esta versión:**

| Caso de uso | Rol | Requisito |
|---|---|---|
| Dar de alta y de baja a los usuarios | Administrador | — |
| Cargar el caso, la orden judicial y el operador asignado en una sola transacción; rechazar expedientes y oficios duplicados | Secretario | RF-01, RF-02, RF-03 |
| Validar cada acción contra el rol, el operador asignado, la vigencia de la orden y el estado del equipo, y registrar el rechazo | Sistema | RF-05 |
| Elegir la red de trabajo y detectar los equipos con arp-scan y nmap | Operador | RF-04, RF-06 |
| Decidir en el triage qué equipos son objetivo y cuáles se descartan, con motivo | Operador | RF-04, RF-10 |
| Escanear los objetivos con nmap y analizar la salida con la NVD y, como orientación, con el modelo local | Operador | RF-06, RF-13 |
| Ejecutar comandos en la consola libre, con lista negra y validación del objetivo, registrando comando, salida y rechazos | Operador | RF-07, RNF-03 |
| Registrar cada evento en la cadena de auditoría encadenada | Sistema | RF-08, RNF-01, RNF-04 |
| Verificar la cadena, el hash final y los archivos de evidencia | Secretario y operador | RF-09 |
| Cerrar el caso con motivo y sellar el hash final (cese de la intervención) | Operador | RF-11, RF-12 |
| Generar el informe de procedimiento en HTML (o PDF) con su SHA-256 | Sistema, al cerrar | RF-15 |

Fuera de esta versión: la conexión con los prestadores de Internet (ISP) para identificar a distancia la red del dispositivo.

---

## 2. Requisitos previos

Sistema operativo: distribuciones Linux **basadas en Debian** (Debian, Ubuntu, Kali), 64 bits, **con escritorio**: la consola libre se abre en una terminal de la sesión gráfica. Probado en Kali Linux rolling y en Ubuntu 24.04.

| Componente | Versión de referencia | Uso | ¿Obligatorio? |
|---|---|---|---|
| Python | 3.12 o 3.13 | Lenguaje del sistema | Sí |
| python3-venv | el de la distribución | Entorno virtual | Sí |
| PostgreSQL | 16 (mínimo 14) | Base de datos | Sí |
| git | 2.x | Obtención del código | Sí |
| nmap | 7.94 | Detección y escaneo | Sí |
| arp-scan | 1.10.0 | Detección en capa 2 | Sí |
| libcap2-bin (`setcap`) | el de la distribución | Permisos de red sin root | Sí |
| Emulador de terminal | qterminal, xfce4-terminal, gnome-terminal, konsole o xterm | Consola libre | Sí |
| openssl | el de la distribución | Certificado para HTTPS | Sólo para entrar desde otras PCs |
| Ollama | vigente | Sugerencias del modelo local | No |
| weasyprint | 62 o superior | Informe en PDF | No |

Hardware mínimo: 2 núcleos, 4 GB de RAM y 2 GB libres en disco; con el modelo local, 8 GB de RAM. Se necesita una cuenta con permisos de `sudo` para instalar.

```bash
sudo apt update
sudo apt install -y git python3 python3-venv python3-pip postgresql postgresql-contrib nmap arp-scan libcap2-bin openssl xterm
sudo systemctl enable --now postgresql
```

(`xterm` sólo hace falta si el escritorio no trae ninguna de las terminales de la tabla.)

Verificación:

```bash
python3 --version      # Python 3.12.x o 3.13.x
psql --version         # psql (PostgreSQL) 16.x
nmap --version | head -1
```

---

## 3. Obtención del código

```bash
git clone https://github.com/totokugelmann/sharur.git
cd sharur
git checkout v3.0.0
git describe --tags    # debe mostrar: v3.0.0
```

---

## 4. Configuración

```bash
cp .env.example .env
python3 -c "import secrets; print(secrets.token_urlsafe(32))"
```

Copiar el valor que imprime el segundo comando en `WEB_SECRET_KEY` del `.env`. Es lo único que hay que completar para usar la web desde la propia notebook: el `DATABASE_URL` de ejemplo apunta a la base que crea la sección 5, y ninguna variable contiene credenciales reales.

| Variable | Significado | Valor de ejemplo |
|---|---|---|
| `APP_ENV` | Entorno de ejecución | `development` |
| `DATABASE_URL` | Conexión a PostgreSQL | `postgresql+psycopg2://sharur_user:sharur_pass@localhost:5432/sharur_db` |
| `ZONA_HORARIA` | Zona del juzgado: define qué día es «hoy» para la vigencia de la orden. La hora sale siempre del servidor de base de datos | `America/Argentina/Buenos_Aires` |
| `WEB_HOST`, `WEB_PUERTO` | Dónde escucha la web | `127.0.0.1`, `8443` |
| `WEB_CERTIFICADO`, `WEB_CLAVE_CERTIFICADO` | Certificado para HTTPS (obligatorio si `WEB_HOST` no es 127.0.0.1) | vacío |
| `WEB_REDES_PERMITIDAS` | Redes desde las que se acepta entrar a la web. La red del imputado nunca va acá | `127.0.0.1/32,::1/128` |
| `WEB_SECRET_KEY` | Firma de la cookie de sesión | el valor generado arriba |
| `WEB_INACTIVIDAD_MINUTOS` | Cierre de sesión por inactividad | `30` |
| `WEB_TERMINAL` | Terminal para la consola libre (vacío: se busca una instalada) | vacío |
| `OLLAMA_URL`, `OLLAMA_MODEL`, `OLLAMA_TIMEOUT` | Modelo local y su tiempo máximo de respuesta, en segundos | `http://localhost:11434/api/chat`, `sharur-qwen`, `600` |
| `NVD_API_URL` | API de la base nacional de vulnerabilidades | `https://services.nvd.nist.gov/rest/json/cves/2.0` |
| `NVD_API_KEY` | Clave opcional de la NVD (amplía el límite de consultas) | vacío |
| `NVD_CACHE_PATH`, `NVD_CACHE_TTL_HORAS` | Caché local de consultas a la NVD | `logs/nvd_cache.json`, `24` |
| `EVIDENCE_STORAGE_DIR` | Archivos de evidencia (salidas de herramientas y de la consola) | `./evidence_storage` |
| `REPORTS_DIR` | Informes de procedimiento | `./reports` |
| `LOG_LEVEL`, `LOG_DIR` | Nivel y carpeta de registros de la aplicación | `INFO`, `./logs` |

Las listas de control de la consola no se configuran en `.env`: están en `app/core/config.py`.

- `CONSOLE_BANNED_BINARIES`, 11 binarios destructivos que se rechazan aunque se escriban con ruta: `rm`, `mv`, `dd`, `mkfs`, `shred`, `wipe`, `shutdown`, `reboot`, `halt`, `poweroff` e `init`.
- `CONSOLE_BANNED_PATTERNS`, 11 patrones de redirección, encadenado e inyección: las palabras `rm`, `dd`, `mkfs`, `shutdown` y `reboot`, y `>`, `>>`, `|`, `&&`, `$(…)` y `` `…` ``.

---

## 5. Base de datos

### 5.1 Crear la base y el usuario

El script es idempotente: **borra la base anterior** y deja siempre el mismo estado (base `sharur_db`, usuario `sharur_user`, permisos sobre el schema `public`). No usarlo sobre una base con casos que haya que conservar.

```bash
sudo -u postgres psql -f scripts/init_db.sql
```

Debe terminar con `Sharur: base sharur_db y usuario sharur_user listos.`

### 5.2 Esquema y migraciones

Con el entorno virtual de la sección 6.1 activado:

```bash
python scripts/crear_esquema.py
```

Crea siete tablas (`casos`, `casos_operadores`, `dispositivos`, `eventos_auditoria`, `hallazgos`, `ordenes` y `usuarios`), el trigger `trg_prevent_audit_modification`, que rechaza la modificación y el borrado de eventos de auditoría, y marca la base en la última migración de Alembic. Debe informar `Auditoría append-only: activa (trigger)`.

Para **actualizar** una base existente a una versión nueva no se recrea nada: se aplican las migraciones (17 en esta versión, hasta la revisión `e7a9c1e3b5d7`).

```bash
alembic upgrade head
alembic current        # debe mostrar e7a9c1e3b5d7 (head)
```

La web compara la versión de la base con la del código al arrancar y no arranca si difieren.

### 5.3 Datos de prueba

El sistema trabaja exclusivamente con **datos sintéticos**. El escenario de la sección 8:

| Campo | Valor del escenario |
|---|---|
| Número de expediente | `EXP-DEMO-001/2026` |
| Número de oficio | `OF-DEMO-001` |
| Número de la orden | `ORD-DEMO-001` |
| Juez firmante | `Juez de demostración` |
| Identificación del imputado | `Persona sintética` |
| Vigencia | desde hoy hasta dentro de 30 días |
| Alcance | `Red de laboratorio` |
| Fundamento legal | `Demostración con datos sintéticos` |
| Usuarios | `admin.demo`, `secretario.demo` y `operador.demo` (sección 7) |
| Red de trabajo | una red de laboratorio aislada (sección 8.2) |

Para repetir el recorrido desde cero se vuelven a ejecutar 5.1 y 5.2.

---

## 6. Instalación de dependencias y ejecución

### 6.1 Entorno virtual y dependencias

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

`requirements.txt` fija la versión exacta de cada dependencia (lista en el README, sección 3).

### 6.2 Modelo de IA local (opcional)

Sólo para las sugerencias del anexo del informe. Sin él, el análisis informa lo que la NVD verifica y avisa que el modelo no respondió.

```bash
curl -fsSL https://ollama.com/install.sh | sh
ollama pull huihui_ai/qwen3.5-abliterated:4b
ollama create sharur-qwen -f Modelfile
ollama list    # debe listar sharur-qwen; anotar su ID para el acta
```

El servicio queda escuchando en `localhost:11434`. Para el informe en PDF, opcionalmente: `sudo apt install -y libpango-1.0-0 libpangoft2-1.0-0 && pip install weasyprint`.

### 6.3 Permisos de red y primer administrador

```bash
sudo scripts/web/permisos_herramientas.sh
python scripts/crear_admin.py
```

El primer comando les da a nmap y arp-scan las capacidades de red (`setcap`) una sola vez, para que la web no corra como root; el script indica cómo quitarlas. El segundo pide el nombre (3 a 32 caracteres: minúsculas, números, punto, guion o guion bajo) y la contraseña (al menos 8 caracteres) del administrador; usar `admin.demo` para el recorrido.

### 6.4 Arranque

Desde una terminal **de la sesión gráfica** de la notebook (no por ssh), para que la consola libre pueda abrir su ventana:

```bash
source venv/bin/activate
python sharur_web.py
```

Al arrancar comprueba la conexión, el esquema, las migraciones y que exista un administrador, y se niega a correr como root. Después muestra `Kestrel 3.0.0 · interfaz web` y la dirección para entrar: `http://127.0.0.1:8443`. Se conecta a PostgreSQL en `localhost:5432` y, si está instalado, a Ollama en `localhost:11434`; la única salida a Internet es la consulta opcional a la NVD.

### 6.5 Detención

`Ctrl+C` en la terminal donde corre la web. Un trabajo en curso (detección o análisis) se pierde, pero lo que ya registró queda en la cadena.

---

## 7. Usuarios de demostración

No hay usuarios predefinidos. El administrador se crea con `crear_admin.py` (sección 6.3) y los demás, desde la web (sección 8.2, paso 1). Las contraseñas las elige quien instala, con al menos 8 caracteres.

| Usuario | Rol | Lo crea |
|---|---|---|
| `admin.demo` | Administrador | `scripts/crear_admin.py` |
| `secretario.demo` | Secretario | el administrador, en la web |
| `operador.demo` | Operador | el administrador, en la web |

La base usa el usuario de prueba `sharur_user` con contraseña `sharur_pass`, válido sólo en la máquina local. Ninguno de estos datos es una credencial real.

---

## 8. Verificación

### 8.1 Prueba de humo

Con la web arrancada (6.4), abrir `http://127.0.0.1:8443` en el navegador de la notebook: debe aparecer la pantalla de ingreso de Kestrel, sin mensajes de error en la terminal.

### 8.2 Recorrido de los casos de uso

Usar una **red de laboratorio aislada** sobre la que se tenga autorización: por ejemplo, la red «solo anfitrión» de un hipervisor con una segunda máquina virtual como objetivo, o la red NAT de la máquina virtual. No escanear redes de terceros.

1. **Usuarios.** Ingresar como `admin.demo` → **Usuarios** → **Nuevo usuario**: `secretario.demo` con rol secretario y `operador.demo` con rol operador → **Crear usuario**. Resultado: los dos figuran en **Usuarios registrados**. **Salir**.
2. **Caso y orden (RF-01, RF-02, RF-03).** Ingresar como `secretario.demo` → **Nuevo caso** (pantalla «Nuevo caso y orden judicial») → completar con el escenario de 5.3 y elegir `operador.demo` → **Revisar antes de guardar** → **Guardar el caso**. Resultado: la página del caso #1 con sus datos y la orden.
3. **Duplicado (RF-01).** **Nuevo caso** con el expediente `EXP-DEMO-001/2026` → **Revisar antes de guardar**. Resultado: `Ya existe un caso con el expediente 'EXP-DEMO-001/2026'.` y no se guarda nada. **Salir**.
4. **Red de trabajo y triage (RF-04, RF-06, RF-10).** Ingresar como `operador.demo` → **Mis casos** → el caso → **1 · Red de trabajo y triage** → elegir la interfaz de la red de laboratorio → **Detectar la red del imputado**. La detección corre en segundo plano y la página muestra el avance. Después, en **Decisión sobre cada equipo**, marcar como objetivo el equipo de laboratorio y descartar los demás con un motivo → **Revisar las decisiones** → **Confirmar y registrar**.
5. **Objetivos (RF-06, RF-13).** **2 · Objetivos: escaneo y análisis** → **Escanear y analizar** en el objetivo. Resultado: los servicios que encontró nmap y, si la NVD responde, los CVE que vincula al producto y la versión. Sin Internet aparece `NVD no disponible`; sin Ollama, el aviso de que el modelo no respondió. Ninguno de los dos interrumpe el caso.
6. **Consola libre (RF-07, RNF-03).** **3 · Consola libre**: se abre una terminal en la notebook. Ingresar la contraseña de `operador.demo`; la consola fija el objetivo del triage. Probar, reemplazando `IP` por la del objetivo:
   - `nmap -sn IP` → se ejecuta; muestra `Comando terminado` y la ruta del archivo de evidencia.
   - `nmap -sn 10.0.0.5` → `BLOQUEADO: Intento de apuntar a 10.0.0.5. Tu objetivo es IP.`
   - `/usr/bin/shred -u /tmp/prueba IP` → `BLOQUEADO: El binario 'shred' está en la lista negra.`
   - `salir`.
7. **Verificación (RF-09).** En la página del caso, **Verificar la cadena**. Resultado: `Íntegra` con la cantidad de eventos, y los archivos de evidencia íntegros.
8. **Cierre (RF-11, RF-12, RF-15).** **Cerrar el caso** → motivo `Fin de la demostración` → **Cerrar y sellar el caso**. Resultado: el caso queda cerrado, con su hash final, y el informe `informe_caso_1_AAAAMMDD_HHMMSS.html` aparece en **Verificación e informe**.
9. **Hash final.** **Verificar la cadena y el hash final**. Resultado: `Coincide con el guardado al cerrar`. Ese es el valor que se informa al juzgado por oficio. **Salir**.
10. **Informe.** Ingresar como `secretario.demo` → **Casos** → el caso → descargar el informe. Resultado: el «Informe de procedimiento — Caso #1», con la orden, el triage, la evidencia, el anexo del modelo, la cadena y los archivos de evidencia.
11. **Comprobación en la base:**

```bash
sudo -u postgres psql -d sharur_db -c "SELECT numero_causa, estado, hash_reporte_final FROM casos;"
sudo -u postgres psql -d sharur_db -c "SELECT secuencia, tipo_evento, left(hash_evento,16) AS hash, left(hash_evento_anterior,16) AS anterior FROM eventos_auditoria ORDER BY secuencia;"
```

Resultado: el caso figura `cerrado_manual` con un hash final de 64 caracteres, y la columna `anterior` de cada evento coincide con el `hash` del evento previo.

---

## 9. Pruebas automatizadas

```bash
source venv/bin/activate
pytest -q
```

Resultado esperado: `209 passed, 3 skipped`. Las 212 pruebas cubren la cadena de auditoría y su bloqueo, el cierre, el alta del caso, los usuarios, el gating, el triage, la consola, el parser de nmap, la NVD, la validación de citas, el informe, la web y el control de migraciones al arrancar. No requieren Ollama ni Internet.

Las tres omitidas necesitan un PostgreSQL real: escritores simultáneos sobre un mismo caso, hora y fecha tomadas del servidor y hash final recalculado con el servidor en hora argentina. Para correrlas, con una base de prueba vacía:

```bash
SHARUR_TEST_PG_URL=postgresql+psycopg2://USUARIO:CLAVE@localhost:5432/BASE_DE_PRUEBA pytest -q
```

Resultado esperado: `212 passed`. La medición de concurrencia (diez escritores simultáneos sobre un mismo caso) está en `scripts/medir_concurrencia.py`.

El canal de integración continua (`.github/workflows/ci.yml`) ejecuta la batería con Python 3.12 y 3.13 ante cada push a cualquier rama y cada etiqueta `v*`: https://github.com/totokugelmann/sharur/actions

---

## 10. Problemas frecuentes

| Síntoma | Causa | Solución |
|---|---|---|
| `Peer authentication failed for user "postgres"` | `psql -U postgres` desde el usuario propio | Usar `sudo -u postgres psql -f scripts/init_db.sql` |
| `template database has a collation version mismatch` | Kali/Debian rolling tras actualizar glibc | El script de 5.1 lo corrige; volver a ejecutarlo |
| `permission denied for schema public` | PostgreSQL 15 o superior | Volver a ejecutar 5.1, que otorga el permiso conectado a `sharur_db` |
| `error: externally-managed-environment` | `pip` fuera del entorno virtual | `source venv/bin/activate` antes de `pip install` |
| `alembic: command not found` | Entorno virtual sin activar | `source venv/bin/activate` |
| `La base no tiene el esquema de Kestrel` | Base nueva o sin migrar | `python scripts/crear_esquema.py` (nueva) o `alembic upgrade head` (existente) |
| `La base está en la revisión … y esta versión de Kestrel necesita …` | Código actualizado sin migrar la base | `alembic upgrade head` |
| `Todavía no hay ningún administrador` | Falta 6.3 | `python scripts/crear_admin.py` |
| `No inicies la web como root` | Se lanzó con `sudo` | Iniciarla con el usuario normal; `permisos_herramientas.sh` una vez |
| `Kestrel no puede escribir en estas rutas` | `reports/`, `logs/` o `evidence_storage/` los creó una versión que corría con sudo | Una sola vez: `sudo chown -R "$USER": reports logs evidence_storage` |
| `arp-scan no tiene permisos de red` | Falta `setcap` | `sudo scripts/web/permisos_herramientas.sh` |
| `es un túnel de capa 3` | Se eligió una interfaz `tun` | Usar una red de capa 2 (cable, Wi-Fi o VPN TAP) |
| La detección no encuentra otros equipos | Red inalámbrica con aislamiento de clientes | Usar una red cableada o la red de laboratorio del hipervisor |
| `no hay una pantalla donde abrir la terminal` | La web se inició fuera del escritorio (ssh o servicio) | Iniciarla desde la sesión gráfica (6.4) |
| La consola dice `No hay equipos marcados como OBJETIVO` | Falta el triage, o se descartó todo | Hacer el triage en la web y volver a abrir la consola |
| `NVD no disponible` en el análisis | Sin Internet o límite de consultas | Repetir el análisis con conexión o cargar `NVD_API_KEY` |
| El modelo no respondió | Ollama apagado o modelo sin crear | `ollama serve` y 6.2 |
| El informe sale sólo en HTML | `weasyprint` sin instalar | Instalarlo (6.2) o imprimir el HTML a PDF |
| `No hay clave de firma de sesiones` (aviso al iniciar) | `WEB_SECRET_KEY` vacía | Generarla (sección 4); sin ella las sesiones se pierden al reiniciar |

Los problemas de acceso desde otras PCs (HTTPS, certificado, redes permitidas) están en `docs/WEB.md`, sección 8.

---

## 11. Terceros e inteligencia artificial

**Componentes de terceros.** Versión, licencia y motivo: Capítulo IX, apartado IX.4, del informe final. Resumen: Python (PSF License); PostgreSQL (PostgreSQL License); FastAPI y SQLAlchemy, Alembic, pydantic, pydantic-settings y pytest (MIT); Starlette, Uvicorn, Jinja2, itsdangerous, python-dotenv y httpx2 (BSD-3-Clause); python-multipart, bcrypt y requests (Apache-2.0); psycopg2-binary (LGPL-3.0 con excepciones); nmap (Nmap Public Source License); arp-scan (GPL-3.0); Ollama (MIT); el modelo base `huihui_ai/qwen3.5-abliterated:4b` (Apache-2.0, según su ficha) y weasyprint (BSD-3-Clause).

**Declaración de uso de inteligencia artificial sobre el código.** La misma tabla figura en la sección 7 del README y en la Bitácora Individual.

| Herramienta | Función | Pieza (commit) | Fecha | Verificación posterior del autor |
|---|---|---|---|---|
| DeepSeek | Ayuda puntual en partes del código | sin commits identificables | septiembre de 2026 | Revisión del código antes de integrarlo |
| Claude (Anthropic) | Canal de integración continua, pruebas de la cadena y `pytest.ini` | 9b8d5ba | 02/10/2026 | `pytest` local 5/5 y corrida exitosa en GitHub Actions |
| Claude (Anthropic) | README de la versión v1 | 6102e4b | 02/10/2026 | Clonado y recorrido en máquina virtual |
| Claude Code (Claude Opus 4.8) | Búsqueda de CVE por producto y versión, riesgo global, exportación del informe y limpieza | 8462e9e | 14/11/2026 | Batería de pruebas y recorrido manual del análisis |
| Claude Code (Claude Opus 4.8) | Registro del CPE coincidente; opción «Volver» del informe; corrección de la exportación | 02bd4ca, 24fe6bc, 7e7c78d | 14/11/2026 | Batería de pruebas y exportación manual del informe |
| Claude Code (Claude Opus 4.8) | Interfaz de consola con rich y corrección del menú de exportación | ada8a12 | 15/11/2026 | 51/51 pruebas y recorrido completo en consola |
| Claude Code (Claude Opus 4.8) | README de la v2.0 (limitaciones y alcance pericial) | 04bbd87 | 15/11/2026 | Lectura completa y recorrido de la instalación |
| Claude (Anthropic) | Manual de la v2.0.1, la declaración del README y las versiones fijadas | e384d70 | 15/11/2026 | Recorrido completo del manual en máquina limpia |
| Claude (Anthropic) y DeepSeek | Asistencia en parte de los commits de la iteración 4 hechos por el autor: Alembic, usuarios y roles, orden con operador único, triage, gating por dispositivo e informe al cierre | 14a341f a 7f9f07b | 27 a 30/11/2026 | Batería de pruebas local y en el canal |
| Claude Code (Claude Opus 5.5) | Triage por reglas, severidad desde el CVSS, alta del caso en una transacción, bloqueo por caso y hora del servidor, esquema desde cero e interfaz web para los tres roles | 7316154, ff70b0e, b3f2ab1, aaa2223, d563d4e, 68664da, 8f1144d, 14a952d | 02/12/2026 | Batería de pruebas local y en el canal antes de fusionar |
| Claude Code (Claude Opus 5.5) | Consola con los objetivos del triage y evidencia verificable, cadena sellada al cierre, evidencia de arp-scan y nmap, verificación de archivos, informe de procedimiento, coincidencia por producto en la NVD, canal en todas las ramas y limpieza | 1b4d77c, 3508310, b83be6e, d20d0fe, 80a8eae, 4483145, ba37114, 2b4c423, 6f6ad9e, b6d8dd5, 5527233, 14aceb7, 537d2e8, 2f96e4b, cec3bb2, 3cb60a1, 3596794 | 03/12/2026 | Batería de pruebas local y en el canal antes de fusionar |
| Claude Code (Claude Opus 5.5) | Control de migraciones al arrancar, límites de longitud y cambio de nombre de la interfaz a Kestrel | 943042a, eeede21, f2363d5 | 04/12/2026 | Batería de pruebas local y en el canal antes de fusionar |
| Claude Code (Claude Opus 5.5) | Este manual, el README y `docs/WEB.md` de la v3.0.0 | etiqueta v3.0.0 | 05/12/2026 | Lectura del autor antes de fusionar |

Los commits de Claude Code se generaron como parches que el autor revisó, probó y aplicó; diez de los del 02 y 03/12 perdieron la línea «Co-Authored-By» al aplicarse (detalle en el README, sección 7). Ninguna herramienta auxiliar se empleó sobre datos de causas judiciales reales.

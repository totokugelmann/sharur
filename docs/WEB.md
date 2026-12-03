# Interfaz web · Sharur

Sharur corre en la notebook del operador y se usa desde el navegador. La web reemplaza a la CLI: usa los mismos servicios, así que las reglas (gating, triage, análisis) y la cadena de auditoría son las mismas.

```
   PC del secretario ─┐  HTTPS, sólo desde la red institucional
   PC del admin ──────┼──────────────►  NOTEBOOK (Sharur + PostgreSQL + Ollama)
                      │                     │
              (red institucional)           └── VPN de capa 2 / red del domicilio
                                                (detección y escaneo, sin acceso a la web)
```

- **Desde la notebook** se entra siempre: `http://127.0.0.1:8443` o, con HTTPS, `https://127.0.0.1:8443`.
- **Desde otras PCs** se entra sólo si la notebook está conectada a la red institucional, con HTTPS y con esa red en `WEB_REDES_PERMITIDAS`. Así el secretario puede cargar la orden desde su PC.
- **Durante un procedimiento**, la notebook se conecta a la red del imputado (VPN o red del lugar). Esa red no está en la lista: desde ahí la web contesta 403.

Roles:
- **Administrador:** usuarios.
- **Secretario:** carga de casos, verificación e informes.
- **Operador:** sólo sus casos (red de trabajo, triage, objetivos, consola y cierre).

---

## 1. Instalación (una vez)

1. **Paquetes del sistema** (en Kali ya vienen casi todos):
   ```bash
   sudo apt install postgresql python3-venv git nmap arp-scan
   ```
2. **Sharur y su base de datos:**
   ```bash
   git clone https://github.com/totokugelmann/sharur.git && cd sharur
   sudo -u postgres psql -f scripts/init_db.sql      # crea la base y su usuario (borra una anterior)
   cp .env.example .env
   python3 -m venv venv && source venv/bin/activate && pip install -r requirements.txt
   python scripts/crear_esquema.py                   # tablas, auditoría append-only y Alembic
   ```
3. **La firma de las sesiones:** en el `.env`, completá `WEB_SECRET_KEY` con el valor que da:
   ```bash
   python3 -c "import secrets; print(secrets.token_urlsafe(32))"
   ```
4. **El primer administrador y los permisos de red:**
   ```bash
   python scripts/crear_admin.py                     # el primer administrador
   sudo scripts/web/permisos_herramientas.sh         # nmap y arp-scan sin correr la web como root
   ```

La web **no se inicia como root**. `permisos_herramientas.sh` les da a nmap y arp-scan las capacidades de red (`setcap`), y Sharur llama a nmap con `--privileged` para que las use. Ojo: cualquier usuario de la notebook puede usar esas herramientas con esos permisos. En una notebook dedicada es aceptable; el script dice cómo quitarlos.

## 2. Iniciar

Desde la sesión gráfica de la notebook, para que la consola libre pueda abrir su terminal:

```bash
source venv/bin/activate
python sharur_web.py
```

Al iniciar comprueba la base y avisa si falta el esquema o el administrador. Después muestra las direcciones para entrar. Para detenerla: Ctrl+C.

## 3. Entrar desde la red institucional

1. **Generar el certificado** con la notebook conectada a la red institucional:
   ```bash
   scripts/web/generar_certificado.sh               # usa las IPs actuales; o pasale la IP
   ```
   Crea, en `certs/` (no se versiona):
   - una autoridad propia, `sharur-ca.crt`;
   - el certificado de la web, para `localhost`, el nombre de la notebook y sus IPs.

   Si cambia la IP, se vuelve a ejecutar: la autoridad se reutiliza.
2. **Configurar el `.env`:**
   ```
   WEB_HOST=0.0.0.0
   WEB_CERTIFICADO=certs/sharur-web.crt
   WEB_CLAVE_CERTIFICADO=certs/sharur-web.key
   WEB_REDES_PERMITIDAS=127.0.0.1/32,::1/128,192.168.10.0/24     # la red institucional
   ```
3. **Instalar la autoridad en cada PC:** en el navegador de cada PC que entre, instalar `certs/sharur-ca.crt` como autoridad de confianza (sólo ese archivo; las `.key` no salen de la notebook).
4. **Recomendado:** pedir una IP fija (o una reserva de DHCP) para la notebook. Si la notebook usa `ufw`, permitir el puerto sólo desde esa red:
   ```bash
   sudo ufw allow from 192.168.10.0/24 to any port 8443 proto tcp
   ```

Sin HTTPS, la web se niega a escuchar fuera de `127.0.0.1`.

## 4. Durante un procedimiento

1. **Conectar la notebook a la red del imputado.** Puede ser el cable o Wi-Fi del lugar, o una VPN **de capa 2** hacia el domicilio (por ejemplo OpenVPN en modo TAP). Por un túnel de capa 3 (WireGuard, OpenVPN TUN, IPsec) arp-scan no ve los equipos, y Sharur no deja usarlo para la detección.
2. **Esa red no va en `WEB_REDES_PERMITIDAS`.**
3. **En la web, Red de trabajo y triage:** elegí la interfaz de esa red. La pantalla muestra cada interfaz con su red, su puerta de enlace y si es la que sale a internet. **No elijas la red institucional.** La elección queda en la cadena (evento `RED_DE_TRABAJO`) y en el informe.

## 5. Uso

1. **Administrador → Usuarios:** alta de secretarios y operadores, y baja lógica. Al dar de baja, la sesión de ese usuario se corta. Si era operador con casos abiertos, se avisa, porque la asignación no se cambia.
2. **Secretario → Nuevo caso:** datos del caso, orden y operador. Pasa por una pantalla de revisión antes de guardar, y todo se guarda junto o no se guarda nada.
3. **Operador → Mis casos → el caso:**
   1. **Red de trabajo y triage:** la detección (arp-scan + nmap) corre en segundo plano y la página muestra el avance. Después se decide cada equipo: objetivo, o descartado con motivo. Hay una revisión antes de registrar.
   2. **Objetivos:** escaneo nmap y análisis en segundo plano. Primero se verifica en la NVD; después el modelo local propone hallazgos, que tienen que citar la evidencia. Puede tardar varios minutos. Lo verificado por la NVD se confirma antes de esperar al modelo.
   3. **Consola libre:** se explica en la sección 6.
   4. **Cerrar el caso:** pide un motivo. Sella el caso con su hash final y genera el informe.
4. **Verificar la cadena** (todos los roles que ven el caso): recalcula la cadena y, si el caso está cerrado, el hash final. Ese hash es el que se informa al juzgado por oficio.
5. **Informes:**
   - se descargan desde el caso;
   - mientras el caso está abierto, el operador puede generar un informe parcial, que queda en la cadena;
   - el informe se muestra con una política que no ejecuta nada.

Cada caso admite un trabajo a la vez (detección o análisis). Los trabajos viven en memoria: si se reinicia la web, se pierde el avance de los que estaban en curso, pero lo ya registrado queda en la cadena.

## 6. Consola libre

El botón abre una terminal **en la notebook** con la consola del caso (`sharur_consola.py`). Por eso sólo funciona desde el navegador de la notebook.

1. **Ingreso:** la consola pide la contraseña del operador y comprueba que sea el operador asignado y que el caso siga abierto.
2. **Objetivo:** lo toma de los equipos marcados como objetivo en el triage. Si hay uno, lo fija solo; si hay varios, se elige por número, y `cambiar` permite pasar a otro sin cerrar la consola. El objetivo pasa por el gating (vigencia y operador). Cada comando tiene que incluir su IP.
3. **Registro:** cada comando, su salida (con hash y archivo de evidencia) y cada rechazo quedan en la cadena. Los rechazos incluyen los binarios destructivos, los patrones de inyección y otra IP distinta del objetivo.

La terminal se busca sola (`x-terminal-emulator`, qterminal, xfce4-terminal, gnome-terminal, konsole o xterm). Para elegir otra: `WEB_TERMINAL` en el `.env`. Si la web no corre dentro del escritorio, avisa que no hay pantalla donde abrirla.

## 7. Actualizar

```bash
git pull
source venv/bin/activate && pip install -r requirements.txt
alembic upgrade head
```

Después hay que reiniciar la web.

## 8. Problemas frecuentes

| Mensaje | Causa | Solución |
|---|---|---|
| `No inicies la web como root` | Se lanzó con sudo | Iniciarla con el usuario normal; `permisos_herramientas.sh` una vez |
| `Sharur no puede escribir en estas rutas` / `No se pudo generar el informe: Permission denied` | `reports/`, `evidence_storage/` o `logs/` los creó la CLI vieja, que corría con sudo | Una sola vez: `sudo chown -R "$USER": reports logs evidence_storage` |
| `hace falta HTTPS` | `WEB_HOST` distinto de 127.0.0.1 sin certificado | Sección 3 |
| `Esta dirección no tiene acceso a Sharur` (403) | La PC no está en `WEB_REDES_PERMITIDAS` | Agregar la red institucional (nunca la del imputado) |
| El navegador avisa que el certificado no es de confianza | Falta instalar `sharur-ca.crt` en esa PC, o cambió la IP de la notebook | Instalar la autoridad; volver a generar el certificado |
| `arp-scan no tiene permisos de red` | Falta `setcap` | `sudo scripts/web/permisos_herramientas.sh` |
| `es un túnel de capa 3` | Se eligió una interfaz `tun` | Usar una VPN de capa 2 (TAP) o la red del lugar |
| La consola dice `No hay equipos marcados como OBJETIVO` | Todavía no se hizo el triage, o se descartó todo | Hacer el triage en la web y volver a abrir la consola |
| `no hay una pantalla donde abrir la terminal` | La web se inició fuera del escritorio (por ssh o como servicio) | Iniciarla desde la sesión gráfica |
| `La base no tiene el esquema` | Base nueva o desactualizada | `crear_esquema.py` (nueva) o `alembic upgrade head` |
| `NVD no disponible` en el análisis | Sin internet, o la NVD caída | Los CVE quedan sin verificar; repetir el análisis con conexión |
| `No hay clave de firma de sesiones` (aviso al iniciar) | `WEB_SECRET_KEY` vacía | Generarla (sección 1); sin ella las sesiones se pierden al reiniciar |

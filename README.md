# VPNPACK (nombre provisional)

Script propio y completo para administrar un VPS Ubuntu 22.04/24.04,
con codigo original. La marca se cambia en la variable `MARCA` del
archivo `vpnpack/vpnpack` (o con `MARCA="Mi Nombre" vpnpack`).

## Instalacion

Repo: `HadesMX/VPNPACK`.
y en `vpnpack/vpnpack` (variable `REPO_URL`) y el comando queda:

```bash
apt-get update && apt-get install -y ca-certificates curl wget && wget https://raw.githubusercontent.com/HadesMX/VPNPACK/main/install && bash install && vpnpack
```

Instalacion local (desde el ZIP descomprimido): `bash install && vpnpack`

## Menu

- **Principal**: estado en vivo (IP, RAM, disco, servicios y puertos).
- **Usuarios SSH**: crear con dias de vigencia y limite de conexiones,
  borrar, cambiar contraseña/fecha/limite, listar, conectados,
  eliminar vencidos y limitador automatico con systemd timer
  (cierra sesiones que pasen el limite y bloquea vencidos).
- **Protocolos** (instalar/activar/desactivar/cambiar puerto, systemd):
  OpenSSH, SSL/TLS+Nginx (SNI libre), WebSocket (detras de Nginx por ruta
  propia con token secreto, compatible X CLOUD), V2Ray/Xray (VMess, VLESS
  y Hysteria2 con usuarios, vencimiento y enlace; Hysteria2 va directo
  por UDP 443 por defecto, SNI libre, certificado Let's Encrypt si ya
  hay dominio o autofirmado con pin en el enlace, Salamander opcional),
  MEEKTLS (POST dentro de TLS detras de Nginx, ruta
  `/meektls` con token secreto, SNI y Host libres), XH2 (un solo stream
  HTTP/2 POST detras de Nginx, ruta `/xh2` con token secreto, parece
  streaming `video/mp2t`, SNI, Host y User-Agent libres), XTCP (TCP crudo propio,
  sin SNI/Host/payload, solo contrasena, directo en los puertos 8080 y 90 sin
  Nginx), XUDP (UDP directo propio, sin SNI/Host/payload, solo contrasena,
  directo en el puerto UDP 443 sin Nginx, parece QUIC), XDNS (tunel
  propio en consultas DNS TXT, UDP 53, exige dominio con registro NS
  hacia el VPS; sin dominio no se instala) y SlowDNS (pendiente de
  dominio con registro NS; comparte el puerto 53 con XDNS, no pueden
  estar activos a la vez).
- **Herramientas**: puertos/firewall, prueba de velocidad, fail2ban,
  bot de Telegram, banner SSH, CheckUser (vigencia de usuarios para
  la app, ver abajo), actualizar el script desde el repo y
  desinstalar el panel (no borra protocolos ni usuarios).

## Archivos

- `install` — instalador.
- `vpnpack/vpnpack` — menu principal.
- `vpnpack/wsproxy` — binario Go estatico del protocolo WebSocket
  (fuente `vpnpack/wsproxy.go`, solo stdlib; escucha solo 127.0.0.1,
  token en `/etc/vpnpack/ws.token`, limites por IP y global).
  En la app sera un modo WebSocket con campos
  servidor/puerto/ruta/token/SNI/Host, sin payload editable:
  el cliente manda el handshake el solo.
- `vpnpack/meek` — binario Go estatico del servidor MEEKTLS
  (fuente `vpnpack/meek.go`, solo stdlib; escucha solo 127.0.0.1:10004,
  token en `/etc/vpnpack/meek.token`, sesiones con expiracion y limites
  por IP/global). Tras Nginx por la ruta `/meektls`: con V2Ray+TLS va en
  el sitio del dominio y si no en sitio TLS propio con certificado
  autofirmado y `server_name _`, asi que el SNI y el Host de la app son
  libres (cualquier IP o dominio, tambien Cloudflare). Unica salvedad:
  si SSL+Nginx comparte el 443, el `ssl_preread` manda el SNI del dominio
  de V2Ray a Nginx y cualquier otro SNI a SSH por SSL.
- `vpnpack/h2` — binario Go estatico del servidor XH2
  (fuente `vpnpack/h2.go`, solo stdlib; escucha solo 127.0.0.1:10005,
  token en `/etc/vpnpack/h2.token` leido en cada peticion con
  comparacion constante, limites de conexiones global/por IP
  (`X-Real-IP`) y de flujos por conexion/globales, destinos privados
  rechazados salvo `--allow-private 1` de pruebas, registro solo con
  conteos). Contrato: un solo stream HTTP/2 bidireccional, POST a la
  ruta (defecto `/xh2`) con `X-VPNPACK-Token` y
  `Content-Type`/`Accept: video/mp2t` (parece streaming), User-Agent,
  SNI y Host libres; el cuerpo en ambos sentidos son tramas binarias
  (tipo 1B, streamID 4B BE, longitud 2B BE: 0 PAD, 1 OPEN, 2 DATA,
  3 CLOSE, 4 OPEN_OK, 5 OPEN_FAIL, 6 PING, 7 PONG); respuesta 200
  `video/mp2t` continua con flush por trama y 404 generico sin/mal
  token o ruta/metodo malos. Como no se usa x/net, el binario escucha
  en TLS con certificado autofirmado generado al arrancar (net/http
  activa HTTP/2 solo sobre TLS) y Nginx deriva la ruta con
  `grpc_pass grpcs://127.0.0.1:10005`, `grpc_ssl_verify off` y
  `grpc_set_header` para token/`X-Real-IP`/Host (y
  Content-Type/Accept/User-Agent del cliente). Tras Nginx por el 443:
  con V2Ray+TLS va en el sitio del dominio, con MEEKTLS en su sitio
  TLS propio compartido (un solo `default_server`, rutas separadas) y
  si no en sitio TLS propio con certificado autofirmado y
  `server_name _`, asi que el SNI y el Host de la app son libres
  (cualquier IP o dominio, tambien Cloudflare); ademas la ruta va en
  los sitios en claro de V2Ray (80 sin TLS) y WebSocket cuando ya
  existen. Unica salvedad: si SSL+Nginx comparte el 443, el
  `ssl_preread` manda el SNI del dominio de V2Ray a Nginx y cualquier
  otro SNI a SSH por SSL.
- `vpnpack/xless` — binario Go estatico del servidor XLESS
  (fuente `vpnpack/xless.go`, solo stdlib; diseno propio tipo
  VLESS, sin codigo de V2Fly). Dos transportes con el mismo
  protocolo crudo: websocket tras Nginx por ruta propia
  (defecto `/xless`; escucha solo en 127.0.0.1:10006 en HTTP,
  handshake websocket manual, frames binarios enmascarados del
  cliente y sin mascara del servidor, fragmentacion,
  ping/pong y close; ruta mala o sin upgrade, 404 generico) y
  TCP+TLS directo en puerto configurable (defecto 8446,
  0 = apagado, certificado autofirmado al arrancar, SNI
  libre). Cabecera del cliente: magic `XL1`, version 1, UUID
  16B, comando (1=TCP, 2=UDP), tipo de direccion (1=IPv4,
  2=dominio con longitud 1B, 3=IPv6), direccion y puerto 2B
  BE (en UDP la inicial puede ser 0.0.0.0:0). Valida el UUID
  contra `/etc/vpnpack/xless.db` (`nombre:uuid:vence`, 600,
  leido en cada conexion, vencidos rechazados) y responde
  1 byte (0=OK ya conectado, 1=fallo y cierra); luego relevo
  TCP crudo o tramas UDP `[longitud total 2B BE][tipo]
  [direccion][puerto 2B][payload]` con la direccion de origen
  en las respuestas, un socket UDP por sesion. Destinos
  privados/loopback rechazados salvo `--allow-private 1` de
  pruebas, limites global/por IP (`X-Real-IP` tras Nginx),
  timeouts de handshake y registro solo con conteos. Tras
  Nginx por el 443: con V2Ray+TLS va en el sitio del dominio,
  con MEEKTLS/XH2 en su sitio TLS propio compartido y si no en
  sitio TLS propio con certificado autofirmado y
  `server_name _` (SNI y Host libres), conviviendo con
  SSL/V2Ray/WebSocket/MEEKTLS/XH2 por SNI/ruta; ademas la ruta
  va en los sitios en claro de V2Ray y WebSocket cuando ya
  existen. Unica salvedad: si SSL+Nginx comparte el 443, el
  `ssl_preread` manda el SNI del dominio de V2Ray a Nginx y
  cualquier otro SNI a SSH por SSL. En el panel: Protocolos →
  XLESS → crear/borrar/listar/renovar/ver enlace/eliminar
  vencidos, instalar/activar, desactivar y ruta/puerto TLS
  (servicio systemd `vpnpack-xless`, idempotente con reversion
  si `nginx -t` o el arranque fallan; firewall solo para el
  puerto TLS directo si esta activo). Enlace:
  `xless://<uuid>@<host>:443?ruta=%2Fxless&tls=1&sni=<dominio o vacio>&host=&tipo=ws#<nombre>`
  (host = dominio de V2Ray si hay, si no la IP publica; el
  puerto es el publico de la ruta, 443 salvo sitio propio en
  otro puerto).
- `vpnpack/tcp` — binario Go estatico del servidor XTCP (TCP crudo propio)
  (fuente `vpnpack/tcp.go`, solo stdlib; escucha directo en el puerto
  publicos, defecto 8080 y 90, sin Nginx; contrasena en `/etc/vpnpack/tcp.pass`
  con permisos 600, generada si no existe y nunca en el repo; limites
  por IP/global y de flujos). Sin SNI, sin Host y sin payload: saludo
  con prueba HMAC de la contrasena (si no coincide, cierre en silencio)
  y tramas AES-256-GCM multiplexadas. El nombre visible es XTCP y se cambia en la
  variable `TCP_NOMBRE` de `vpnpack/vpnpack` (y la constante
  `nombreProtocolo` de `tcp.go`); las cadenas del contrato con la app
  no cambian con el nombre. En la app es un modo con campos
  servidor/puerto/contrasena.
- `vpnpack/udp` — binario Go estatico del servidor XUDP (UDP directo propio)
  (fuente `vpnpack/udp.go`, solo stdlib; escucha directo en el puerto UDP
  publico, defecto 443, sin Nginx; parece QUIC y no choca con XDNS
  en 53/udp; contrasena en
  `/etc/vpnpack/udp.pass` con permisos 600, generada si no existe y nunca en
  el repo; limites por IP/global y de flujos). Sin SNI, sin Host y sin
  payload: saludo con prueba HMAC de la contrasena (si no coincide,
  silencio total) y tramas AES-256-GCM multiplexadas con fiabilidad propia
  (seq por flujo, ACK acumulado, retransmision a los ~600 ms, ventana de
  64 tramas o 256 KB por flujo, sesiones que expiran a los ~120 s). En la
  app es un modo con campos servidor/puerto/contrasena. Si la red bloquea
  UDP, no pasa.
- `vpnpack/dns` — binario Go estatico del servidor XDNS (tunel propio en
  DNS TXT) (fuente `vpnpack/dns.go`, solo stdlib; escucha UDP 53 y exige
  dominio con registro NS hacia el VPS: el panel lo pide y sin dominio no
  instala; contrasena en `/etc/vpnpack/dns.pass` con permisos 600, generada
  si no existe y nunca en el repo; limites por IP de origen/global y de
  flujos). Sin SNI, sin Host y sin payload: cada consulta TXT lleva una
  trama AES-256-GCM en el qname (base32) y cada respuesta TXT trae una
  trama de bajada o PAD, con la misma fiabilidad que XUDP y retransmision
  en los polls siguientes. Lento por diseno (una trama por consulta,
  DATA de bajada de hasta 512 bytes) y depende de que el resolver no
  cachee ni filtre TXT. En la app es un modo con campos
  dominio/contrasena (y el resolver que elija el cliente). SlowDNS
  tambien usaria el puerto 53: no pueden estar activos a la vez.
- `vpnpack/checkuser` — binario Go estatico del servidor CheckUser
  (fuente `vpnpack/checkuser.go`, solo stdlib). HTTPS directo en el
  puerto **8443** (contrato fijo), sin Nginx, con certificado
  autofirmado generado al arrancar (la app debe aceptarlo, como
  `curl -k`) y SNI/Host libres (acepta cualquiera). Contrato:
  `POST /checkUser` con JSON `{"username":"..."}` o
  `GET /checkUser?username=...` responde
  `{"exists":bool,"username":"...","expiry":"YYYY-MM-DD"|null,"days_remaining":int|null,"active":bool}`
  (`days_remaining` negativo si ya vencio, 0 el dia del vencimiento
  aun activo; `expiry`/`days_remaining` null si no vence o no
  consta). Lee `/etc/vpnpack/usuarios.db` (`usuario:limite:vence`)
  en cada peticion y usa `chage -l` como respaldo si el usuario no
  esta en la DB o no tiene fecha en ella; nunca expone contrasenas
  ni tokens. Limite de 30 peticiones/minuto por IP, timeouts
  cortos, cuerpo acotado, ruta/metodo malos 404 generico, usuario
  invalido 400 generico y registro solo con conteos (sin usuario
  ni IP). En el panel: Herramientas → CheckUser →
  instalar/desactivar/ver datos (servicio systemd
  `vpnpack-checkuser`, firewall 8443/tcp, idempotente con
  reversion si no arranca; si otro servicio ya usa el 8443 —p. ej.
  el sitio TLS propio de MEEKTLS/XH2— no se instala, y si CheckUser
  esta activo ese sitio se mueve a 8444). Recuerda abrir tambien
  8443/tcp en el firewall del proveedor (AWS, etc.).
- `vpnpack/limitar.sh` — limitador de conexiones/vencimientos.
- Datos en el VPS: `/etc/vpnpack/` (usuarios.db, certificados, clientes).

## Notas

- Todo con `apt-get` y systemd; el WebSocket es binario Go, sin Python.
- Idempotente: reinstalar un protocolo no rompe lo demas; la config
- **No probado todavia en un VPS real ni en el telefono**: sintaxis
  revisada y, para XUDP, XDNS, XH2 y XLESS, pruebas locales del
  contrato con cliente propio (`go test udp.go udp_test.go`,
  `go test dns.go dns_test.go`, `go test h2.go h2_test.go`,
  `go test xless.go xless_test.go` y
  `go test checkuser.go checkuser_test.go` en
  `vpnpack/`; el entorno de desarrollo bloquea las respuestas UDP por
  socket, asi que esas pruebas llaman directo al manejador, y la de
  XH2 usa un cliente HTTP/2 real contra el servidor TLS local, sin
  Nginx de por medio: el paso por `grpcs` de Nginx queda sin probar;
  CheckUser ademas se probo local en HTTPS con `curl -k`, usuario
  existente y no existente; XLESS se probo local con cliente
  websocket manual y TLS directo contra eco TCP, UUID
  bueno/malo/vencido, ruta mala 404 y UDP con socket falso de
  eco: el paso por Nginx y el telefono quedan sin probar).
  Antes de usarlo en produccion, probarlo en una maquina de prueba
  y abrir los puertos en el firewall del proveedor (AWS, etc.).

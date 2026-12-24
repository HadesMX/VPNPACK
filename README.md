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
  propia con token secreto, compatible X CLOUD), V2Ray/Xray (VMess y VLESS,
  entrega el enlace), MEEKTLS (POST dentro de TLS detras de Nginx, ruta
  `/meektls` con token secreto, SNI y Host libres), XTCP (TCP crudo propio,
  sin SNI/Host/payload, solo contrasena, directo en los puertos 8080 y 90 sin
  Nginx) y SlowDNS (pendiente de dominio con registro NS).
- **Herramientas**: puertos/firewall, prueba de velocidad, fail2ban,
  script desde el repo y desinstalar el panel (no borra protocolos
  ni usuarios).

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
- `vpnpack/limitar.sh` — limitador de conexiones/vencimientos.
- Datos en el VPS: `/etc/vpnpack/` (usuarios.db, certificados, clientes).

## Notas

- Todo con `apt-get` y systemd; el WebSocket es binario Go, sin Python.
- Idempotente: reinstalar un protocolo no rompe lo demas; la config
- **No probado todavia en un VPS real**: solo sintaxis revisada.
  Antes de usarlo en produccion, probarlo en una maquina de prueba
  y abrir los puertos en el firewall del proveedor (AWS, etc.).

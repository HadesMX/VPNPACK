# VPNPACK (nombre provisional)

Script propio y completo para administrar un VPS Ubuntu 22.04/24.04,
con codigo original. La marca se cambia en la variable `MARCA` del
archivo `vpnpack/vpnpack` (o con `MARCA="Mi Nombre" vpnpack`).

## Instalacion

Repo: `HadesMX/vpnpack`.
y en `vpnpack/vpnpack` (variable `REPO_URL`) y el comando queda:

```bash
apt-get update && apt-get install -y ca-certificates curl wget && wget https://raw.githubusercontent.com/HadesMX/vpnpack/main/install && bash install && vpnpack
```

Instalacion local (desde el ZIP descomprimido): `bash install && vpnpack`

## Menu

- **Principal**: estado en vivo (IP, RAM, disco, servicios y puertos).
- **Usuarios SSH**: crear con dias de vigencia y limite de conexiones,
  borrar, cambiar contraseña/fecha/limite, listar, conectados,
  eliminar vencidos y limitador automatico con systemd timer
  (cierra sesiones que pasen el limite y bloquea vencidos).
- **Protocolos** (instalar/activar/desactivar/cambiar puerto, systemd):
  OpenSSH, Dropbear, Squid, SSL/TLS (stunnel con certificado propio),
  WebSocket Python propio (modo GET o directo, hacia SSH), OpenVPN
  (genera `cliente.ovpn`), WireGuard (genera cliente + QR), V2Ray/Xray
  (VLESS, entrega el enlace), Shadowsocks (libev; el SSR original esta
  abandonado) y SlowDNS (pendiente de dominio con registro NS).
- **Herramientas**: puertos/firewall, prueba de velocidad, fail2ban,
  usuario/contraseña de Squid, bot de Telegram opcional, actualizar
  script desde el repo y desinstalar el panel (no borra protocolos
  ni usuarios).

## Archivos

- `install` — instalador.
- `vpnpack/vpnpack` — menu principal.
- `vpnpack/wsproxy.py` — proxy WebSocket propio (python3).
- `vpnpack/limitar.sh` — limitador de conexiones/vencimientos.
- Datos en el VPS: `/etc/vpnpack/` (usuarios.db, certificados, clientes).

## Notas

- Todo con `apt-get`, systemd y python3; nada de python2.
- Idempotente: reinstalar un protocolo no rompe lo demas; la config
  original de Squid se respalda como `squid.conf.orig`.
- **No probado todavia en un VPS real**: solo sintaxis revisada.
  Antes de usarlo en produccion, probarlo en una maquina de prueba
  y abrir los puertos en el firewall del proveedor (AWS, etc.).

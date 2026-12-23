#!/usr/bin/env python3
"""WebSocket SSH propio: payload HTTP GET -> SSH local.

Diseno (compatible con X CLOUD, modo SSH-Payload):
- Escucha SOLO en 127.0.0.1; la puerta publica es Nginx, que
  deriva una ruta propia (defecto /ws-ssh) hasta aqui.
- Exige un token secreto en la cabecera X-VPNPACK-Token. El token
  vive en un archivo del servidor (defecto /etc/vpnpack/ws.token,
  permisos 600) y se lee en cada handshake, asi rotarlo surte
  efecto sin reiniciar. Comparacion en tiempo constante.
- Sin token, con token malo, ruta distinta o metodo distinto
  responde un 404 generico, igual que una ruta que no existe.
- Limite global de conexiones y limite por IP real (Nginx manda
  X-Real-IP sobrescrito con la IP del cliente; como solo se
  escucha en 127.0.0.1, nadie mas puede inyectar esa cabecera).
- Handshake con timeout y tamano maximo; tras el 101 releva
  bytes crudos solo hacia 127.0.0.1:<puerto SSH>.
- La respuesta imita un WebSocket real: si viene
  Sec-WebSocket-Key se calcula Sec-WebSocket-Accept, y puede
  llevar una cabecera de relleno de longitud aleatoria.
- Registro sin secretos: nunca se escribe el token ni el payload.

Uso:
  wsproxy.py --port 10003 --route /ws-ssh \
             --token-file /etc/vpnpack/ws.token [--dest-port 22]
             [--max-global 64] [--max-ip 8] [--pad 1]
"""
import argparse
import base64
import hashlib
import hmac
import secrets
import socket
import sys
import threading
import time
from email.utils import formatdate

GUID_WS = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
MAX_CABECERAS = 16384
TIMEOUT_HANDSHAKE = 10

RESPUESTA_404 = (
    b"HTTP/1.1 404 Not Found\r\n"
    b"Server: nginx\r\n"
    b"Content-Type: text/html\r\n"
    b"Content-Length: 146\r\n"
    b"Connection: close\r\n"
    b"\r\n"
    b"<html>\r\n<head><title>404 Not Found</title></head>\r\n"
    b"<body>\r\n<center><h1>404 Not Found</h1></center>\r\n"
    b"<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n"
)


def registrar(mensaje):
    # Solo hora, IP y resultado: nunca token ni payload.
    print("%s %s" % (time.strftime("%Y-%m-%d %H:%M:%S"), mensaje),
          file=sys.stderr, flush=True)


class Limites:
    """Limite global (semaforo) y por IP (contador con candado)."""

    def __init__(self, max_global, max_ip):
        self.global_ = threading.BoundedSemaphore(max_global)
        self.max_ip = max_ip
        self.por_ip = {}
        self.candado = threading.Lock()

    def tomar_global(self):
        return self.global_.acquire(blocking=False)

    def soltar_global(self):
        try:
            self.global_.release()
        except ValueError:
            pass

    def tomar_ip(self, ip):
        with self.candado:
            if self.por_ip.get(ip, 0) >= self.max_ip:
                return False
            self.por_ip[ip] = self.por_ip.get(ip, 0) + 1
            return True

    def soltar_ip(self, ip):
        with self.candado:
            quedan = self.por_ip.get(ip, 0) - 1
            if quedan > 0:
                self.por_ip[ip] = quedan
            else:
                self.por_ip.pop(ip, None)


def leer_token(ruta_archivo):
    try:
        with open(ruta_archivo, "r", encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return ""


def analizar_cabeceras(buf):
    """Devuelve (metodo, ruta, dict cabeceras en minusculas) o None."""
    texto = buf.decode("latin-1", "ignore")
    lineas = texto.split("\r\n")
    partes = lineas[0].split(" ")
    if len(partes) < 2:
        return None
    metodo, ruta = partes[0], partes[1]
    cabeceras = {}
    for linea in lineas[1:]:
        if ":" in linea:
            nombre, valor = linea.split(":", 1)
            cabeceras[nombre.strip().lower()] = valor.strip()
    return metodo, ruta, cabeceras


def respuesta_101(cabeceras, relleno):
    lineas = [
        "HTTP/1.1 101 Switching Protocols",
        "Server: nginx",
        "Date: " + formatdate(usegmt=True),
        "Upgrade: websocket",
        "Connection: Upgrade",
    ]
    clave = cabeceras.get("sec-websocket-key", "")
    if clave:
        resumen = hashlib.sha1((clave + GUID_WS).encode("ascii", "ignore"))
        accept = base64.b64encode(resumen.digest()).decode("ascii")
        lineas.append("Sec-WebSocket-Accept: " + accept)
    if relleno:
        # Longitud aleatoria para que la respuesta no mida siempre igual.
        lineas.append("X-Pad: " + secrets.token_hex(secrets.randbelow(48) + 8))
    return ("\r\n".join(lineas) + "\r\n\r\n").encode("latin-1")


def relevar(origen, destino):
    try:
        while True:
            datos = origen.recv(65536)
            if not datos:
                break
            destino.sendall(datos)
    except OSError:
        pass
    finally:
        for s in (origen, destino):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def atender(cliente, direccion, cfg, limites):
    ip_real = direccion[0]
    ip_tomada = False
    destino = None
    try:
        cliente.settimeout(TIMEOUT_HANDSHAKE)
        buf = b""
        while b"\r\n\r\n" not in buf:
            if len(buf) > MAX_CABECERAS:
                cliente.sendall(RESPUESTA_404)
                registrar("%s rechazado (cabeceras grandes)" % ip_real)
                return
            trozo = cliente.recv(4096)
            if not trozo:
                return
            buf += trozo
        cabecera, resto = buf.split(b"\r\n\r\n", 1)
        analizado = analizar_cabeceras(cabecera)
        if analizado is None:
            cliente.sendall(RESPUESTA_404)
            registrar("%s rechazado (handshake invalido)" % ip_real)
            return
        metodo, ruta, cabeceras = analizado
        # IP real tras Nginx (cabecera sobrescrita por Nginx).
        ip_real = cabeceras.get("x-real-ip", "").strip() or direccion[0]

        ruta_ok = ruta == cfg.route or ruta.startswith(cfg.route + "?")
        token_esperado = leer_token(cfg.token_file)
        token_recibido = cabeceras.get("x-vpnpack-token", "")
        token_ok = bool(token_esperado) and hmac.compare_digest(
            token_recibido, token_esperado)
        if metodo != "GET" or not ruta_ok or not token_ok:
            cliente.sendall(RESPUESTA_404)
            registrar("%s rechazado (404)" % ip_real)
            return
        if not limites.tomar_ip(ip_real):
            cliente.sendall(RESPUESTA_404)
            registrar("%s rechazado (limite por IP)" % ip_real)
            return
        ip_tomada = True

        destino = socket.create_connection(
            ("127.0.0.1", cfg.dest_port), timeout=5)
        cliente.sendall(respuesta_101(cabeceras, cfg.pad))
        if resto:
            destino.sendall(resto)
        cliente.settimeout(None)
        destino.settimeout(None)
        registrar("%s aceptado" % ip_real)
        hilo = threading.Thread(
            target=relevar, args=(destino, cliente), daemon=True)
        hilo.start()
        relevar(cliente, destino)
        hilo.join(timeout=5)
    except OSError:
        pass
    finally:
        if ip_tomada:
            limites.soltar_ip(ip_real)
        for s in (cliente, destino):
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass


def main():
    parser = argparse.ArgumentParser(description="WebSocket SSH propio")
    parser.add_argument("--port", type=int, default=10003,
                        help="puerto interno en 127.0.0.1")
    parser.add_argument("--route", default="/ws-ssh",
                        help="ruta propia que deriva Nginx")
    parser.add_argument("--token-file", default="/etc/vpnpack/ws.token")
    parser.add_argument("--dest-port", type=int, default=22,
                        help="puerto SSH local destino")
    parser.add_argument("--max-global", type=int, default=64)
    parser.add_argument("--max-ip", type=int, default=8)
    parser.add_argument("--pad", type=int, default=1,
                        help="1 = relleno aleatorio en la respuesta")
    cfg = parser.parse_args()
    if not cfg.route.startswith("/"):
        cfg.route = "/" + cfg.route

    limites = Limites(cfg.max_global, cfg.max_ip)
    servidor = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    servidor.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    # Solo local: la puerta publica es Nginx.
    servidor.bind(("127.0.0.1", cfg.port))
    servidor.listen(256)
    registrar("escuchando en 127.0.0.1:%d ruta %s" % (cfg.port, cfg.route))
    while True:
        cliente, direccion = servidor.accept()
        if not limites.tomar_global():
            try:
                cliente.sendall(RESPUESTA_404)
            except OSError:
                pass
            cliente.close()
            registrar("%s rechazado (limite global)" % direccion[0])
            continue

        def trabajar(c=cliente, d=direccion):
            try:
                atender(c, d, cfg, limites)
            finally:
                limites.soltar_global()

        threading.Thread(target=trabajar, daemon=True).start()


if __name__ == "__main__":
    main()

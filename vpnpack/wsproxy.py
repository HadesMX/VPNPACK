#!/usr/bin/env python3
"""Proxy WebSocket propio: handshake HTTP Upgrade -> TCP local (SSH).

Uso: wsproxy.py <puerto> <destino_host> <destino_puerto> [get|direct]
- get: exige primera linea GET y responde 101 Switching Protocols.
- direct: acepta cualquier primera linea HTTP y responde 101.
Tras el handshake releva bytes crudos en ambos sentidos.
"""
import socket
import sys
import threading

PUERTO = int(sys.argv[1]) if len(sys.argv) > 1 else 8080
DEST_HOST = sys.argv[2] if len(sys.argv) > 2 else "127.0.0.1"
DEST_PUERTO = int(sys.argv[3]) if len(sys.argv) > 3 else 22
MODO = sys.argv[4] if len(sys.argv) > 4 else "get"

RESPUESTA = (
    b"HTTP/1.1 101 Switching Protocols\r\n"
    b"Upgrade: websocket\r\n"
    b"Connection: Upgrade\r\n"
    b"\r\n"
)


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


def atender(cliente):
    try:
        cliente.settimeout(30)
        buf = b""
        while b"\r\n\r\n" not in buf and len(buf) < 16384:
            trozo = cliente.recv(4096)
            if not trozo:
                cliente.close()
                return
            buf += trozo
        primera = buf.split(b"\r\n", 1)[0].decode("latin-1", "ignore")
        if MODO == "get" and not primera.startswith("GET "):
            cliente.sendall(b"HTTP/1.1 403 Forbidden\r\n\r\n")
            cliente.close()
            return
        destino = socket.create_connection((DEST_HOST, DEST_PUERTO), timeout=15)
        cliente.sendall(RESPUESTA)
        resto = buf.split(b"\r\n\r\n", 1)[1]
        if resto:
            destino.sendall(resto)
        cliente.settimeout(None)
        destino.settimeout(None)
        hilo = threading.Thread(target=relevar, args=(destino, cliente), daemon=True)
        hilo.start()
        relevar(cliente, destino)
    except OSError:
        try:
            cliente.close()
        except OSError:
            pass


def main():
    servidor = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    servidor.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    servidor.bind(("0.0.0.0", PUERTO))
    servidor.listen(256)
    while True:
        cliente, _ = servidor.accept()
        threading.Thread(target=atender, args=(cliente,), daemon=True).start()


if __name__ == "__main__":
    main()

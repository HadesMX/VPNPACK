// WebSocket SSH propio (Go, solo stdlib): payload HTTP GET -> SSH local.
//
// Mismo contrato que la version Python anterior:
//   - Escucha SOLO en 127.0.0.1; la puerta publica es Nginx, que
//     deriva una ruta propia (defecto /ws-ssh) hasta aqui.
//   - Exige token secreto en la cabecera X-VPNPACK-Token. El token
//     vive en un archivo del servidor (defecto /etc/vpnpack/ws.token,
//     permisos 600) y se lee en cada handshake, asi rotarlo surte
//     efecto sin reiniciar. Comparacion en tiempo constante.
//   - Sin token, token malo, ruta distinta o metodo distinto:
//     404 generico, igual que una ruta que no existe.
//   - Limite global y por IP real (X-Real-IP que Nginx sobrescribe;
//     como solo se escucha en 127.0.0.1, nadie mas puede inyectarla).
//   - Handshake con timeout y tamano maximo; tras el 101 releva
//     bytes crudos solo hacia 127.0.0.1:<puerto SSH>.
//   - Respuesta tipo WebSocket real: Sec-WebSocket-Accept si viene
//     Sec-WebSocket-Key, Server/Date y X-Pad de longitud aleatoria.
//   - Registro sin secretos: nunca token ni payload.
//
// Uso:
//
//	wsproxy --port 10003 --route /ws-ssh \
//	        --token-file /etc/vpnpack/ws.token [--dest-port 22]
//	        [--max-global 64] [--max-ip 8] [--pad 1]
package main

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	guidWS           = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	maxCabeceras     = 16384
	timeoutHandshake = 10 * time.Second
)

var respuesta404 = []byte(
	"HTTP/1.1 404 Not Found\r\n" +
		"Server: nginx\r\n" +
		"Content-Type: text/html\r\n" +
		"Content-Length: 146\r\n" +
		"Connection: close\r\n" +
		"\r\n" +
		"<html>\r\n<head><title>404 Not Found</title></head>\r\n" +
		"<body>\r\n<center><h1>404 Not Found</h1></center>\r\n" +
		"<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n")

func registrar(formato string, args ...interface{}) {
	// Solo hora, IP y resultado: nunca token ni payload.
	fmt.Fprintf(os.Stderr, "%s %s\n",
		time.Now().Format("2006-01-02 15:04:05"),
		fmt.Sprintf(formato, args...))
}

type config struct {
	port      int
	route     string
	tokenFile string
	destPort  int
	maxGlobal int
	maxIP     int
	pad       int
}

type limites struct {
	global chan struct{}
	maxIP  int
	mu     sync.Mutex
	porIP  map[string]int
}

func nuevosLimites(maxGlobal, maxIP int) *limites {
	return &limites{
		global: make(chan struct{}, maxGlobal),
		maxIP:  maxIP,
		porIP:  make(map[string]int),
	}
}

func (l *limites) tomarGlobal() bool {
	select {
	case l.global <- struct{}{}:
		return true
	default:
		return false
	}
}

func (l *limites) soltarGlobal() {
	select {
	case <-l.global:
	default:
	}
}

func (l *limites) tomarIP(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.porIP[ip] >= l.maxIP {
		return false
	}
	l.porIP[ip]++
	return true
}

func (l *limites) soltarIP(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.porIP[ip] <= 1 {
		delete(l.porIP, ip)
	} else {
		l.porIP[ip]--
	}
}

func leerToken(ruta string) string {
	datos, err := os.ReadFile(ruta)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(datos))
}

// analizarCabeceras devuelve metodo, ruta y cabeceras en minusculas.
func analizarCabeceras(buf []byte) (string, string, map[string]string, bool) {
	lineas := strings.Split(string(buf), "\r\n")
	partes := strings.Split(lineas[0], " ")
	if len(partes) < 2 {
		return "", "", nil, false
	}
	cabeceras := make(map[string]string)
	for _, linea := range lineas[1:] {
		if i := strings.Index(linea, ":"); i >= 0 {
			nombre := strings.ToLower(strings.TrimSpace(linea[:i]))
			cabeceras[nombre] = strings.TrimSpace(linea[i+1:])
		}
	}
	return partes[0], partes[1], cabeceras, true
}

func respuesta101(cabeceras map[string]string, relleno bool) []byte {
	var b strings.Builder
	b.WriteString("HTTP/1.1 101 Switching Protocols\r\n")
	b.WriteString("Server: nginx\r\n")
	b.WriteString("Date: " + time.Now().UTC().Format("Mon, 02 Jan 2006 15:04:05 GMT") + "\r\n")
	b.WriteString("Upgrade: websocket\r\n")
	b.WriteString("Connection: Upgrade\r\n")
	if clave := cabeceras["sec-websocket-key"]; clave != "" {
		resumen := sha1.Sum([]byte(clave + guidWS))
		b.WriteString("Sec-WebSocket-Accept: " +
			base64.StdEncoding.EncodeToString(resumen[:]) + "\r\n")
	}
	if relleno {
		// Longitud aleatoria para que la respuesta no mida siempre igual.
		n := make([]byte, 1)
		rand.Read(n)
		pad := make([]byte, int(n[0])%48+8)
		rand.Read(pad)
		b.WriteString("X-Pad: " + hex.EncodeToString(pad) + "\r\n")
	}
	b.WriteString("\r\n")
	return []byte(b.String())
}

func relevar(origen, destino net.Conn) {
	io.Copy(destino, origen)
	if tc, ok := destino.(*net.TCPConn); ok {
		tc.CloseWrite()
	}
}

func atender(cliente net.Conn, cfg *config, lim *limites) {
	ipReal, _, _ := net.SplitHostPort(cliente.RemoteAddr().String())
	ipTomada := false
	var destino net.Conn
	defer func() {
		if ipTomada {
			lim.soltarIP(ipReal)
		}
		cliente.Close()
		if destino != nil {
			destino.Close()
		}
	}()

	cliente.SetDeadline(time.Now().Add(timeoutHandshake))
	lector := bufio.NewReaderSize(cliente, 4096)
	var buf []byte
	for !bytes.Contains(buf, []byte("\r\n\r\n")) {
		if len(buf) > maxCabeceras {
			cliente.Write(respuesta404)
			registrar("%s rechazado (cabeceras grandes)", ipReal)
			return
		}
		trozo := make([]byte, 4096)
		n, err := lector.Read(trozo)
		if n > 0 {
			buf = append(buf, trozo[:n]...)
		}
		if err != nil {
			return
		}
	}
	partes := bytes.SplitN(buf, []byte("\r\n\r\n"), 2)
	cabecera, resto := partes[0], partes[1]
	metodo, ruta, cabeceras, ok := analizarCabeceras(cabecera)
	if !ok {
		cliente.Write(respuesta404)
		registrar("%s rechazado (handshake invalido)", ipReal)
		return
	}
	if ip := strings.TrimSpace(cabeceras["x-real-ip"]); ip != "" {
		ipReal = ip
	}

	rutaOK := ruta == cfg.route || strings.HasPrefix(ruta, cfg.route+"?")
	tokenEsperado := leerToken(cfg.tokenFile)
	tokenRecibido := cabeceras["x-vpnpack-token"]
	tokenOK := tokenEsperado != "" &&
		hmac.Equal([]byte(tokenRecibido), []byte(tokenEsperado))
	if metodo != "GET" || !rutaOK || !tokenOK {
		cliente.Write(respuesta404)
		registrar("%s rechazado (404)", ipReal)
		return
	}
	if !lim.tomarIP(ipReal) {
		cliente.Write(respuesta404)
		registrar("%s rechazado (limite por IP)", ipReal)
		return
	}
	ipTomada = true

	var err error
	destino, err = net.DialTimeout("tcp",
		net.JoinHostPort("127.0.0.1", strconv.Itoa(cfg.destPort)),
		5*time.Second)
	if err != nil {
		return
	}
	if _, err := cliente.Write(respuesta101(cabeceras, cfg.pad != 0)); err != nil {
		return
	}
	if len(resto) > 0 {
		if _, err := destino.Write(resto); err != nil {
			return
		}
	}
	cliente.SetDeadline(time.Time{})
	registrar("%s aceptado", ipReal)

	hecho := make(chan struct{})
	go func() {
		io.Copy(destino, lector)
		if tc, ok := destino.(*net.TCPConn); ok {
			tc.CloseWrite()
		}
		close(hecho)
	}()
	relevar(destino, cliente)
	<-hecho
}

func main() {
	cfg := &config{}
	flag.IntVar(&cfg.port, "port", 10003, "puerto interno en 127.0.0.1")
	flag.StringVar(&cfg.route, "route", "/ws-ssh", "ruta propia que deriva Nginx")
	flag.StringVar(&cfg.tokenFile, "token-file", "/etc/vpnpack/ws.token", "archivo del token")
	flag.IntVar(&cfg.destPort, "dest-port", 22, "puerto SSH local destino")
	flag.IntVar(&cfg.maxGlobal, "max-global", 64, "limite global de conexiones")
	flag.IntVar(&cfg.maxIP, "max-ip", 8, "limite de conexiones por IP")
	flag.IntVar(&cfg.pad, "pad", 1, "1 = relleno aleatorio en la respuesta")
	flag.Parse()
	if !strings.HasPrefix(cfg.route, "/") {
		cfg.route = "/" + cfg.route
	}

	lim := nuevosLimites(cfg.maxGlobal, cfg.maxIP)
	servidor, err := net.Listen("tcp",
		net.JoinHostPort("127.0.0.1", strconv.Itoa(cfg.port)))
	if err != nil {
		registrar("no se pudo escuchar: %v", err)
		os.Exit(1)
	}
	registrar("escuchando en 127.0.0.1:%d ruta %s", cfg.port, cfg.route)
	for {
		cliente, err := servidor.Accept()
		if err != nil {
			continue
		}
		if !lim.tomarGlobal() {
			cliente.Write(respuesta404)
			cliente.Close()
			ip, _, _ := net.SplitHostPort(cliente.RemoteAddr().String())
			registrar("%s rechazado (limite global)", ip)
			continue
		}
		go func(c net.Conn) {
			defer lim.soltarGlobal()
			atender(c, cfg, lim)
		}(cliente)
	}
}

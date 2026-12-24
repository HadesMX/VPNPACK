// XLESS propio (Go, solo stdlib): tunel tipo VLESS pero de
// diseno nuestro, sin copiar codigo de V2Fly/Xray. Una conexion
// del cliente = un flujo (TCP o UDP) hacia un destino, con
// usuarios por UUID y fecha de vencimiento.
//
// Transportes (mismo protocolo crudo tras el transporte):
//   - WebSocket tras Nginx (443, ruta configurable, defecto
//     /xless): este servidor escucha SOLO en 127.0.0.1:10006 en
//     HTTP y acepta el Upgrade websocket con handshake manual
//     (Sec-WebSocket-Accept). Frames binarios: el cliente manda
//     enmascarados, el servidor responde sin mascara; se soporta
//     fragmentacion, ping->pong y close. Ruta distinta o sin
//     upgrade: 404 generico, como una ruta que no existe.
//   - TCP+TLS directo (puerto configurable, defecto 8446,
//     0 = apagado): certificado autofirmado generado al
//     arrancar y SNI libre (no se exige ninguno; el cliente
//     debe aceptar el certificado, como curl -k).
//
// Contrato con el cliente (primer mensaje/chunk):
//
//	magic 'X','L','1' + version 1B (=1) + UUID 16B +
//	comando 1B (1=TCP, 2=UDP) + tipo direccion 1B
//	(1=IPv4 4B, 2=dominio: 1B longitud + bytes, 3=IPv6 16B) +
//	direccion + puerto 2B big-endian. Para UDP la direccion
//	inicial puede ser 0.0.0.0:0. Si tras la cabecera ya vienen
//	bytes de payload en el mismo mensaje/chunk, se reenvian tal
//	cual (no se pierden).
//	El servidor valida el UUID contra la DB (nombre:uuid:vence
//	YYYY-MM-DD, leida en CADA conexion; vencidos rechazados) y
//	responde 1 byte: 0=OK, 1=fallo (y cierra). En TCP el OK
//	sale ya conectado al destino y luego hay relevo crudo en
//	ambos sentidos. Los destinos privados/loopback se rechazan
//	salvo --allow-private 1 (solo pruebas).
//	En UDP, tras el OK van tramas en ambos sentidos:
//	[longitud total 2B BE, incluida la propia longitud]
//	[tipo direccion 1B][direccion][puerto 2B BE][payload].
//	Las respuestas llevan la direccion de origen. Un socket
//	UDP por sesion, con timeout de inactividad.
//
// Limites global/por IP (en WS la IP es X-Real-IP de Nginx,
// fiable porque solo se escucha en 127.0.0.1), timeouts de
// handshake y registro solo con conteos: nunca UUID, IP ni
// destinos.
//
// Uso:
//
//	xless --listen-ws 127.0.0.1:10006 --ruta /xless \
//	      --listen-tls 8446 --db /etc/vpnpack/xless.db \
//	      [--allow-private 0] [--max-global 512] [--max-ip 64]
package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	magicXLESS   = "XL1"
	versionXLESS = 1
	cmdTCP       = 1
	cmdUDP       = 2

	dirIPv4    = 1
	dirDominio = 2
	dirIPv6    = 3

	// WebSocket (RFC 6455, subconjunto que usa el contrato).
	wsContinuacion = 0
	wsTexto        = 1
	wsBinario      = 2
	wsClose        = 8
	wsPing         = 9
	wsPong         = 10
	wsGUID         = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

	maxFrameWS     = 4 << 20 // payload maximo por frame del cliente
	trozoEscritura = 32768   // bytes por frame de bajada
	maxTramaUDP    = 65535   // longitud total maxima de trama UDP
	udpInactividad = 180 * time.Second
)

func registrar(formato string, args ...interface{}) {
	// Solo conteos y estado: nunca UUID, IP ni destinos.
	fmt.Fprintf(os.Stderr, "%s %s\n",
		time.Now().Format("2006-01-02 15:04:05"),
		fmt.Sprintf(formato, args...))
}

type config struct {
	listenWS     string
	ruta         string
	listenTLS    string // "8446", "0" (apagado) o "ip:puerto"
	db           string
	allowPrivate int
	maxGlobal    int
	maxIP        int
	handshakeSeg int
	dialSegundos int
}

func configDefecto() *config {
	return &config{
		listenWS:     "127.0.0.1:10006",
		ruta:         "/xless",
		listenTLS:    "8446",
		db:           "/etc/vpnpack/xless.db",
		maxGlobal:    512,
		maxIP:        64,
		handshakeSeg: 10,
		dialSegundos: 10,
	}
}

// direccionTLS convierte --listen-tls en direccion de escucha:
// "0"/"" = apagado, "8446" = ":8446", "ip:puerto" tal cual.
func direccionTLS(valor string) (string, bool) {
	valor = strings.TrimSpace(valor)
	if valor == "" || valor == "0" {
		return "", false
	}
	if strings.Contains(valor, ":") {
		return valor, true
	}
	if _, err := strconv.Atoi(valor); err != nil {
		return "", false
	}
	return ":" + valor, true
}

type contadores struct {
	peticiones  atomic.Int64
	rechazadas  atomic.Int64
	conexiones  atomic.Int64
	flujosOK    atomic.Int64
	flujosFallo atomic.Int64
	bytesSubida atomic.Int64
	bytesBajada atomic.Int64
}

// flujoDatos es el transporte ya establecido (WebSocket o
// TLS crudo): un flujo de bytes en ambos sentidos.
type flujoDatos interface {
	io.Reader
	io.Writer
	Close() error
	SetReadDeadline(t time.Time) error
	SetWriteDeadline(t time.Time) error
}

type servidor struct {
	cfg *config
	ct  contadores

	mu         sync.Mutex
	conexiones int
	porIP      map[string]int

	// abrirUDP se puede sustituir en pruebas (socket falso).
	abrirUDP func() (net.PacketConn, error)
}

func nuevoServidor(cfg *config) *servidor {
	return &servidor{
		cfg:   cfg,
		porIP: make(map[string]int),
		abrirUDP: func() (net.PacketConn, error) {
			return net.ListenPacket("udp", ":0")
		},
	}
}

// reservar aplica los limites global/por IP.
func (srv *servidor) reservar(ip string) bool {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if srv.conexiones >= srv.cfg.maxGlobal ||
		srv.porIP[ip] >= srv.cfg.maxIP {
		return false
	}
	srv.conexiones++
	srv.porIP[ip]++
	srv.ct.conexiones.Add(1)
	return true
}

func (srv *servidor) liberar(ip string) {
	srv.mu.Lock()
	srv.conexiones--
	if srv.porIP[ip] <= 1 {
		delete(srv.porIP, ip)
	} else {
		srv.porIP[ip]--
	}
	srv.mu.Unlock()
}

// ---------------- DB de usuarios ----------------

// analizarUUID acepta con o sin guiones, cualquier caja.
func analizarUUID(texto string) ([16]byte, bool) {
	var uuid [16]byte
	limpio := strings.ReplaceAll(strings.TrimSpace(texto), "-", "")
	if len(limpio) != 32 {
		return uuid, false
	}
	datos, err := hex.DecodeString(limpio)
	if err != nil || len(datos) != 16 {
		return uuid, false
	}
	copy(uuid[:], datos)
	return uuid, true
}

// uuidVigente lee la DB en cada conexion (nombre:uuid:vence
// YYYY-MM-DD) y dice si el UUID existe y no ha vencido. El
// dia del vencimiento aun vale; vence al terminar ese dia.
// Sin fecha o con fecha mala, la linea no vale.
func (srv *servidor) uuidVigente(uuid [16]byte, ahora time.Time) bool {
	datos, err := os.ReadFile(srv.cfg.db)
	if err != nil {
		return false
	}
	for _, linea := range strings.Split(string(datos), "\n") {
		partes := strings.Split(strings.TrimSpace(linea), ":")
		if len(partes) != 3 {
			continue
		}
		guardado, ok := analizarUUID(partes[1])
		if !ok || subtle.ConstantTimeCompare(guardado[:], uuid[:]) != 1 {
			continue
		}
		vence, err := time.ParseInLocation("2006-01-02",
			strings.TrimSpace(partes[2]), time.Local)
		if err != nil {
			return false
		}
		return ahora.Before(vence.AddDate(0, 0, 1))
	}
	return false
}

// ---------------- Direcciones del contrato ----------------

func dominioValido(dominio string) bool {
	if len(dominio) == 0 || len(dominio) > 253 {
		return false
	}
	for _, etiqueta := range strings.Split(dominio, ".") {
		if len(etiqueta) == 0 || len(etiqueta) > 63 ||
			etiqueta[0] == '-' || etiqueta[len(etiqueta)-1] == '-' {
			return false
		}
		for _, ch := range etiqueta {
			ok := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
				(ch >= '0' && ch <= '9') || ch == '-'
			if !ok {
				return false
			}
		}
	}
	return true
}

// leerDireccion lee tipo+direccion+puerto del flujo. Devuelve
// host (IP o dominio) y puerto.
func leerDireccion(lector io.Reader) (string, int, error) {
	var tipo [1]byte
	if _, err := io.ReadFull(lector, tipo[:]); err != nil {
		return "", 0, err
	}
	var host string
	switch tipo[0] {
	case dirIPv4:
		var ip [4]byte
		if _, err := io.ReadFull(lector, ip[:]); err != nil {
			return "", 0, err
		}
		host = net.IP(ip[:]).String()
	case dirIPv6:
		var ip [16]byte
		if _, err := io.ReadFull(lector, ip[:]); err != nil {
			return "", 0, err
		}
		host = net.IP(ip[:]).String()
	case dirDominio:
		var n [1]byte
		if _, err := io.ReadFull(lector, n[:]); err != nil {
			return "", 0, err
		}
		if n[0] == 0 {
			return "", 0, fmt.Errorf("dominio vacio")
		}
		nombre := make([]byte, int(n[0]))
		if _, err := io.ReadFull(lector, nombre); err != nil {
			return "", 0, err
		}
		host = string(nombre)
		if !dominioValido(host) {
			return "", 0, fmt.Errorf("dominio invalido")
		}
	default:
		return "", 0, fmt.Errorf("tipo de direccion invalido")
	}
	var puerto [2]byte
	if _, err := io.ReadFull(lector, puerto[:]); err != nil {
		return "", 0, err
	}
	return host, int(binary.BigEndian.Uint16(puerto[:])), nil
}

// direccionEnTrama analiza tipo+direccion+puerto dentro de una
// trama UDP ya en memoria; devuelve host, puerto y bytes usados.
func direccionEnTrama(datos []byte) (string, int, int, bool) {
	if len(datos) < 1 {
		return "", 0, 0, false
	}
	var host string
	usados := 1
	switch datos[0] {
	case dirIPv4:
		if len(datos) < 1+4+2 {
			return "", 0, 0, false
		}
		host = net.IP(datos[1:5]).String()
		usados += 4
	case dirIPv6:
		if len(datos) < 1+16+2 {
			return "", 0, 0, false
		}
		host = net.IP(datos[1:17]).String()
		usados += 16
	case dirDominio:
		if len(datos) < 2 {
			return "", 0, 0, false
		}
		n := int(datos[1])
		if n == 0 || len(datos) < 2+n+2 {
			return "", 0, 0, false
		}
		host = string(datos[2 : 2+n])
		if !dominioValido(host) {
			return "", 0, 0, false
		}
		usados += 1 + n
	default:
		return "", 0, 0, false
	}
	puerto := int(binary.BigEndian.Uint16(datos[usados : usados+2]))
	return host, puerto, usados + 2, true
}

// tramaUDP arma [longitud total][tipo][direccion][puerto][payload]
// con la direccion de origen (IP) de una respuesta.
func tramaUDP(origen net.Addr, payload []byte) []byte {
	var ip net.IP
	var puerto int
	if udp, ok := origen.(*net.UDPAddr); ok {
		ip, puerto = udp.IP, udp.Port
	} else {
		host, puertoTexto, err := net.SplitHostPort(origen.String())
		if err != nil {
			return nil
		}
		ip = net.ParseIP(host)
		puerto, _ = strconv.Atoi(puertoTexto)
	}
	if ip == nil {
		return nil
	}
	var tipo byte
	var ipBytes []byte
	if ip4 := ip.To4(); ip4 != nil {
		tipo, ipBytes = dirIPv4, ip4
	} else {
		tipo, ipBytes = dirIPv6, ip.To16()
	}
	total := 2 + 1 + len(ipBytes) + 2 + len(payload)
	if total > maxTramaUDP {
		return nil
	}
	trama := make([]byte, total)
	binary.BigEndian.PutUint16(trama[0:2], uint16(total))
	trama[2] = tipo
	copy(trama[3:], ipBytes)
	binary.BigEndian.PutUint16(trama[3+len(ipBytes):], uint16(puerto))
	copy(trama[3+len(ipBytes)+2:], payload)
	return trama
}

func ipPermitida(ip net.IP, permitirPrivadas bool) bool {
	if permitirPrivadas {
		return true
	}
	return !ip.IsLoopback() && !ip.IsPrivate() &&
		!ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast() &&
		!ip.IsMulticast() && !ip.IsUnspecified()
}

// resolverDestino resuelve (si es dominio) y filtra IPs
// privadas/loopback salvo --allow-private 1. Se trabaja con
// la IP ya filtrada, no con el nombre, para que una segunda
// resolucion no cuele una IP privada.
func (srv *servidor) resolverDestino(host string) ([]net.IP, error) {
	plazo := time.Duration(srv.cfg.dialSegundos) * time.Second
	ctx, cancelar := context.WithTimeout(context.Background(), plazo)
	defer cancelar()
	var ips []net.IP
	if ip := net.ParseIP(host); ip != nil {
		ips = []net.IP{ip}
	} else {
		resueltas, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
		ips = resueltas
	}
	permitirPrivadas := srv.cfg.allowPrivate != 0
	var validas []net.IP
	for _, ip := range ips {
		if ipPermitida(ip, permitirPrivadas) {
			validas = append(validas, ip)
		}
	}
	if len(validas) == 0 {
		return nil, fmt.Errorf("sin destino permitido")
	}
	return validas, nil
}

func (srv *servidor) conectarTCP(host string, puerto int) (net.Conn, error) {
	ips, err := srv.resolverDestino(host)
	if err != nil {
		return nil, err
	}
	plazo := time.Duration(srv.cfg.dialSegundos) * time.Second
	marcador := &net.Dialer{Timeout: plazo}
	var ultimoErr error
	for _, ip := range ips {
		conn, err := marcador.Dial("tcp",
			net.JoinHostPort(ip.String(), strconv.Itoa(puerto)))
		if err == nil {
			return conn, nil
		}
		ultimoErr = err
	}
	return nil, ultimoErr
}

// ---------------- WebSocket (handshake y frames manuales) ----------------

func noEncontrado(w http.ResponseWriter) {
	// Generico, como una ruta que no existe en Nginx.
	w.Header().Set("Server", "nginx")
	w.Header().Set("Content-Type", "text/html")
	w.WriteHeader(http.StatusNotFound)
	io.WriteString(w, "<html>\r\n<head><title>404 Not Found</title></head>\r\n"+
		"<body>\r\n<center><h1>404 Not Found</h1></center>\r\n"+
		"<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n")
}

func cabeceraContiene(valor, buscado string) bool {
	for _, parte := range strings.Split(valor, ",") {
		if strings.EqualFold(strings.TrimSpace(parte), buscado) {
			return true
		}
	}
	return false
}

func ipReal(r *http.Request) string {
	// Solo se escucha en 127.0.0.1 tras Nginx: X-Real-IP es
	// fiable y es la IP del cliente para los limites.
	if ip := strings.TrimSpace(r.Header.Get("X-Real-IP")); ip != "" {
		if net.ParseIP(ip) != nil {
			return ip
		}
	}
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return ip
}

// atenderWS es el handler HTTP interno: solo el Upgrade
// websocket a la ruta propia; lo demas, 404 generico.
func (srv *servidor) atenderWS(w http.ResponseWriter, r *http.Request) {
	srv.ct.peticiones.Add(1)
	clave := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	if r.Method != http.MethodGet || r.URL.Path != srv.cfg.ruta ||
		!cabeceraContiene(r.Header.Get("Upgrade"), "websocket") ||
		!cabeceraContiene(r.Header.Get("Connection"), "upgrade") ||
		clave == "" {
		srv.ct.rechazadas.Add(1)
		noEncontrado(w)
		return
	}
	ip := ipReal(r)
	if !srv.reservar(ip) {
		srv.ct.rechazadas.Add(1)
		noEncontrado(w)
		return
	}
	defer srv.liberar(ip)

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		srv.ct.rechazadas.Add(1)
		noEncontrado(w)
		return
	}
	conn, bufer, err := hijacker.Hijack()
	if err != nil {
		srv.ct.rechazadas.Add(1)
		return
	}
	defer conn.Close()

	suma := sha1.Sum([]byte(clave + wsGUID))
	aceptar := base64.StdEncoding.EncodeToString(suma[:])
	respuesta := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + aceptar + "\r\n" +
		"Server: nginx\r\n\r\n"
	conn.SetWriteDeadline(time.Now().Add(
		time.Duration(srv.cfg.handshakeSeg) * time.Second))
	if _, err := io.WriteString(conn, respuesta); err != nil {
		return
	}
	conn.SetWriteDeadline(time.Time{})

	ws := &conexionWS{conn: conn, lector: bufer.Reader}
	srv.atenderFlujo(ws, ip)
}

// conexionWS convierte frames websocket en un flujo de bytes:
// Read entrega el payload de los frames de datos (binario o
// texto, fragmentados o no) en orden; Write manda frames
// binarios sin mascara. Ping se responde con pong y close
// cierra, tambien mientras otro goroutine escribe.
type conexionWS struct {
	conn   net.Conn
	lector *bufio.Reader

	muEscritura sync.Mutex
	cerrado     atomic.Bool

	// Estado de lectura (solo lo toca el goroutine lector).
	pendiente   []byte // payload aun no entregado
	fragmentado bool   // mensaje fragmentado en curso
}

func (c *conexionWS) SetReadDeadline(t time.Time) error {
	return c.conn.SetReadDeadline(t)
}

func (c *conexionWS) SetWriteDeadline(t time.Time) error {
	return c.conn.SetWriteDeadline(t)
}

func (c *conexionWS) Close() error {
	if c.cerrado.Swap(true) {
		return nil
	}
	c.escribirFrame(wsClose, nil)
	return c.conn.Close()
}

// escribirFrame manda un frame sin mascara (servidor).
func (c *conexionWS) escribirFrame(opcode byte, payload []byte) error {
	c.muEscritura.Lock()
	defer c.muEscritura.Unlock()
	var cabecera []byte
	primero := 0x80 | opcode
	switch {
	case len(payload) < 126:
		cabecera = []byte{primero, byte(len(payload))}
	case len(payload) <= 65535:
		cabecera = make([]byte, 4)
		cabecera[0], cabecera[1] = primero, 126
		binary.BigEndian.PutUint16(cabecera[2:4], uint16(len(payload)))
	default:
		cabecera = make([]byte, 10)
		cabecera[0], cabecera[1] = primero, 127
		binary.BigEndian.PutUint64(cabecera[2:10], uint64(len(payload)))
	}
	if _, err := c.conn.Write(cabecera); err != nil {
		return err
	}
	if len(payload) > 0 {
		_, err := c.conn.Write(payload)
		return err
	}
	return nil
}

func (c *conexionWS) Write(datos []byte) (int, error) {
	total := 0
	for len(datos) > 0 {
		trozo := datos
		if len(trozo) > trozoEscritura {
			trozo = trozo[:trozoEscritura]
		}
		if err := c.escribirFrame(wsBinario, trozo); err != nil {
			return total, err
		}
		total += len(trozo)
		datos = datos[len(trozo):]
	}
	return total, nil
}

// leerFrame lee un frame del cliente (debe venir enmascarado)
// y devuelve fin, opcode y payload ya desenmascarado.
func (c *conexionWS) leerFrame() (bool, byte, []byte, error) {
	var cabecera [2]byte
	if _, err := io.ReadFull(c.lector, cabecera[:]); err != nil {
		return false, 0, nil, err
	}
	fin := cabecera[0]&0x80 != 0
	if cabecera[0]&0x70 != 0 { // RSV sin extension negociada
		return false, 0, nil, fmt.Errorf("rsv no soportado")
	}
	opcode := cabecera[0] & 0x0f
	enmascarado := cabecera[1]&0x80 != 0
	longitud := uint64(cabecera[1] & 0x7f)
	switch longitud {
	case 126:
		var extra [2]byte
		if _, err := io.ReadFull(c.lector, extra[:]); err != nil {
			return false, 0, nil, err
		}
		longitud = uint64(binary.BigEndian.Uint16(extra[:]))
	case 127:
		var extra [8]byte
		if _, err := io.ReadFull(c.lector, extra[:]); err != nil {
			return false, 0, nil, err
		}
		longitud = binary.BigEndian.Uint64(extra[:])
	}
	if !enmascarado {
		// El cliente siempre enmascara (RFC 6455); si no, se corta.
		return false, 0, nil, fmt.Errorf("frame sin mascara")
	}
	if opcode >= wsClose && (!fin || longitud > 125) {
		return false, 0, nil, fmt.Errorf("frame de control invalido")
	}
	if longitud > maxFrameWS {
		return false, 0, nil, fmt.Errorf("frame demasiado grande")
	}
	var mascara [4]byte
	if _, err := io.ReadFull(c.lector, mascara[:]); err != nil {
		return false, 0, nil, err
	}
	payload := make([]byte, int(longitud))
	if longitud > 0 {
		if _, err := io.ReadFull(c.lector, payload); err != nil {
			return false, 0, nil, err
		}
		for i := range payload {
			payload[i] ^= mascara[i%4]
		}
	}
	return fin, opcode, payload, nil
}

func (c *conexionWS) Read(datos []byte) (int, error) {
	for len(c.pendiente) == 0 {
		fin, opcode, payload, err := c.leerFrame()
		if err != nil {
			return 0, err
		}
		switch opcode {
		case wsBinario, wsTexto:
			if c.fragmentado {
				return 0, fmt.Errorf("mensaje nuevo sin cerrar el fragmentado")
			}
			c.fragmentado = !fin
			c.pendiente = payload
		case wsContinuacion:
			if !c.fragmentado {
				return 0, fmt.Errorf("continuacion sin mensaje")
			}
			c.fragmentado = !fin
			c.pendiente = payload
		case wsPing:
			c.escribirFrame(wsPong, payload)
		case wsPong:
			// Ignorar.
		case wsClose:
			if !c.cerrado.Swap(true) {
				c.escribirFrame(wsClose, payload)
			}
			c.conn.Close()
			return 0, io.EOF
		default:
			return 0, fmt.Errorf("opcode no soportado")
		}
	}
	n := copy(datos, c.pendiente)
	c.pendiente = c.pendiente[n:]
	return n, nil
}

// ---------------- Protocolo XLESS sobre el transporte ----------------

// atenderFlujo lee la cabecera, valida el UUID y releva.
// lector puede traer payload ya pegado tras la cabecera.
func (srv *servidor) atenderFlujo(flujo flujoDatos, ip string) {
	plazo := time.Duration(srv.cfg.handshakeSeg) * time.Second
	flujo.SetReadDeadline(time.Now().Add(plazo))
	lector := bufio.NewReader(flujo)

	fallo := func() {
		srv.ct.flujosFallo.Add(1)
		flujo.SetWriteDeadline(time.Now().Add(plazo))
		flujo.Write([]byte{1})
		flujo.Close()
	}

	// magic 3B + version 1B + UUID 16B + comando 1B = 21B.
	cabecera := make([]byte, 21)
	if _, err := io.ReadFull(lector, cabecera); err != nil {
		srv.ct.flujosFallo.Add(1)
		flujo.Close()
		return
	}
	var uuid [16]byte
	copy(uuid[:], cabecera[4:20])
	comando := cabecera[20]
	if string(cabecera[0:3]) != magicXLESS ||
		cabecera[3] != versionXLESS ||
		(comando != cmdTCP && comando != cmdUDP) {
		fallo()
		return
	}
	host, puerto, err := leerDireccion(lector)
	if err != nil {
		fallo()
		return
	}
	if !srv.uuidVigente(uuid, time.Now()) {
		fallo()
		return
	}

	if comando == cmdTCP {
		if puerto == 0 {
			fallo()
			return
		}
		destino, err := srv.conectarTCP(host, puerto)
		if err != nil {
			fallo()
			return
		}
		defer destino.Close()
		flujo.SetReadDeadline(time.Time{})
		flujo.SetWriteDeadline(time.Now().Add(plazo))
		if _, err := flujo.Write([]byte{0}); err != nil {
			srv.ct.flujosFallo.Add(1)
			return
		}
		flujo.SetWriteDeadline(time.Time{})
		srv.ct.flujosOK.Add(1)
		srv.relevarTCP(flujo, lector, destino)
		return
	}

	// UDP: la direccion inicial puede ser 0.0.0.0:0 (se ignora;
	// cada trama trae su destino).
	socket, err := srv.abrirUDP()
	if err != nil {
		fallo()
		return
	}
	defer socket.Close()
	flujo.SetWriteDeadline(time.Now().Add(plazo))
	if _, err := flujo.Write([]byte{0}); err != nil {
		srv.ct.flujosFallo.Add(1)
		return
	}
	flujo.SetWriteDeadline(time.Time{})
	srv.ct.flujosOK.Add(1)
	srv.relevarUDP(flujo, lector, socket)
}

// relevarTCP copia en ambos sentidos hasta que un lado cierra;
// entonces se cierra todo (media conexion no se mantiene).
func (srv *servidor) relevarTCP(flujo flujoDatos, lector *bufio.Reader, destino net.Conn) {
	hecho := make(chan struct{})
	go func() {
		n, _ := io.Copy(destino, lector)
		srv.ct.bytesSubida.Add(n)
		destino.Close()
		flujo.Close()
		close(hecho)
	}()
	n, _ := io.Copy(flujo, destino)
	srv.ct.bytesBajada.Add(n)
	destino.Close()
	flujo.Close()
	<-hecho
}

// relevarUDP: tramas del cliente -> socket; respuestas del
// socket -> tramas con la direccion de origen. Termina al
// cerrarse el cliente o tras udpInactividad sin tramas.
func (srv *servidor) relevarUDP(flujo flujoDatos, lector *bufio.Reader, socket net.PacketConn) {
	terminado := make(chan struct{})
	var cerrarUna sync.Once
	cerrar := func() {
		cerrarUna.Do(func() {
			close(terminado)
			socket.Close()
			flujo.Close()
		})
	}
	defer cerrar()

	// Bajada: socket -> cliente.
	go func() {
		buf := make([]byte, maxTramaUDP)
		for {
			socket.SetReadDeadline(time.Now().Add(udpInactividad))
			n, origen, err := socket.ReadFrom(buf)
			if err != nil {
				cerrar()
				return
			}
			trama := tramaUDP(origen, buf[:n])
			if trama == nil {
				continue
			}
			flujo.SetWriteDeadline(time.Now().Add(30 * time.Second))
			if _, err := flujo.Write(trama); err != nil {
				cerrar()
				return
			}
			flujo.SetWriteDeadline(time.Time{})
			srv.ct.bytesBajada.Add(int64(len(trama)))
		}
	}()

	// Subida: cliente -> socket, trama a trama.
	for {
		flujo.SetReadDeadline(time.Now().Add(udpInactividad))
		var cabecera [2]byte
		if _, err := io.ReadFull(lector, cabecera[:]); err != nil {
			return
		}
		total := int(binary.BigEndian.Uint16(cabecera[:]))
		if total < 2+1+4+2 || total > maxTramaUDP {
			return
		}
		resto := make([]byte, total-2)
		if _, err := io.ReadFull(lector, resto); err != nil {
			return
		}
		host, puerto, usados, ok := direccionEnTrama(resto)
		if !ok || puerto == 0 {
			continue // trama mala: se salta, la sesion sigue
		}
		payload := resto[usados:]
		ips, err := srv.resolverDestino(host)
		if err != nil || len(ips) == 0 {
			continue
		}
		destino := &net.UDPAddr{IP: ips[0], Port: puerto}
		socket.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if _, err := socket.WriteTo(payload, destino); err == nil {
			srv.ct.bytesSubida.Add(int64(total))
		}
	}
}

// ---------------- TLS directo ----------------

// certificadoAutofirmado genera el certificado del puerto TLS
// directo al arrancar. SNI libre: no se exige ninguno y el
// cliente acepta el certificado sin verificar el nombre.
func certificadoAutofirmado() (tls.Certificate, error) {
	clave, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serie, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}
	plantilla := &x509.Certificate{
		SerialNumber: serie,
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, plantilla, plantilla,
		&clave.PublicKey, clave)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  clave,
	}, nil
}

// atenderTLS acepta conexiones TLS directas: handshake con
// timeout y el mismo protocolo crudo. SNI libre (GetConfigForClient
// no se usa: cualquier SNI o ninguno entra igual).
func (srv *servidor) atenderTLS(escucha net.Listener) {
	for {
		conn, err := escucha.Accept()
		if err != nil {
			return
		}
		go func(conn net.Conn) {
			defer conn.Close()
			ip, _, err := net.SplitHostPort(conn.RemoteAddr().String())
			if err != nil {
				ip = conn.RemoteAddr().String()
			}
			if !srv.reservar(ip) {
				srv.ct.rechazadas.Add(1)
				return
			}
			defer srv.liberar(ip)
			srv.ct.peticiones.Add(1)
			plazo := time.Duration(srv.cfg.handshakeSeg) * time.Second
			conn.SetDeadline(time.Now().Add(plazo))
			if tlsConn, ok := conn.(*tls.Conn); ok {
				if err := tlsConn.Handshake(); err != nil {
					srv.ct.rechazadas.Add(1)
					return
				}
			}
			conn.SetDeadline(time.Time{})
			srv.atenderFlujo(conn, ip)
		}(conn)
	}
}

func (srv *servidor) servidorHTTP() *http.Server {
	return &http.Server{
		Handler:           http.HandlerFunc(srv.atenderWS),
		ReadHeaderTimeout: time.Duration(srv.cfg.handshakeSeg) * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    16384,
	}
}

func main() {
	cfg := configDefecto()
	flag.StringVar(&cfg.listenWS, "listen-ws", cfg.listenWS,
		"escucha HTTP interna tras Nginx (solo 127.0.0.1)")
	flag.StringVar(&cfg.ruta, "ruta", cfg.ruta, "ruta websocket tras Nginx")
	flag.StringVar(&cfg.ruta, "route", cfg.ruta, "alias de --ruta")
	flag.StringVar(&cfg.listenTLS, "listen-tls", cfg.listenTLS,
		"puerto TLS directo (0 = apagado)")
	flag.StringVar(&cfg.db, "db", cfg.db, "DB de usuarios nombre:uuid:vence")
	flag.IntVar(&cfg.allowPrivate, "allow-private", 0,
		"1 = permitir destinos privados/loopback (solo pruebas)")
	flag.IntVar(&cfg.maxGlobal, "max-global", cfg.maxGlobal, "limite global de conexiones")
	flag.IntVar(&cfg.maxIP, "max-ip", cfg.maxIP, "limite de conexiones por IP")
	flag.IntVar(&cfg.handshakeSeg, "handshake-timeout", cfg.handshakeSeg,
		"segundos para el handshake y la cabecera")
	flag.IntVar(&cfg.dialSegundos, "dial-timeout", cfg.dialSegundos,
		"segundos para conectar/resolver el destino")
	flag.Parse()
	if !strings.HasPrefix(cfg.ruta, "/") {
		cfg.ruta = "/" + cfg.ruta
	}
	if cfg.maxGlobal < 1 || cfg.maxIP < 1 ||
		cfg.handshakeSeg < 1 || cfg.dialSegundos < 1 {
		registrar("configuracion invalida")
		os.Exit(1)
	}
	// La escucha WS es interna: si viene solo el puerto, 127.0.0.1.
	if !strings.Contains(cfg.listenWS, ":") {
		cfg.listenWS = "127.0.0.1:" + cfg.listenWS
	}

	srv := nuevoServidor(cfg)

	escuchaWS, err := net.Listen("tcp", cfg.listenWS)
	if err != nil {
		registrar("no se pudo escuchar WS en %s: %v", cfg.listenWS, err)
		os.Exit(1)
	}
	registrar("XLESS websocket en %s ruta %s (tras Nginx)", cfg.listenWS, cfg.ruta)

	if direccion, activo := direccionTLS(cfg.listenTLS); activo {
		certificado, err := certificadoAutofirmado()
		if err != nil {
			registrar("no se pudo generar el certificado TLS: %v", err)
			os.Exit(1)
		}
		escuchaTLS, err := tls.Listen("tcp", direccion, &tls.Config{
			Certificates: []tls.Certificate{certificado},
			MinVersion:   tls.VersionTLS12,
			NextProtos:   []string{"http/1.1"},
		})
		if err != nil {
			registrar("no se pudo escuchar TLS en %s: %v", direccion, err)
			os.Exit(1)
		}
		registrar("XLESS TLS directo en %s (SNI libre)", direccion)
		go srv.atenderTLS(escuchaTLS)
	}

	// Conteos cada minuto; sin UUID, IP ni destinos.
	go func() {
		reloj := time.NewTicker(time.Minute)
		defer reloj.Stop()
		for range reloj.C {
			srv.mu.Lock()
			conexiones := srv.conexiones
			srv.mu.Unlock()
			registrar("conteos peticiones=%d rechazadas=%d conexiones=%d "+
				"total_conexiones=%d flujos_ok=%d flujos_fallo=%d "+
				"subida=%d bajada=%d",
				srv.ct.peticiones.Load(), srv.ct.rechazadas.Load(), conexiones,
				srv.ct.conexiones.Load(), srv.ct.flujosOK.Load(),
				srv.ct.flujosFallo.Load(),
				srv.ct.bytesSubida.Load(), srv.ct.bytesBajada.Load())
		}
	}()

	if err := srv.servidorHTTP().Serve(escuchaWS); err != nil {
		registrar("servidor detenido: %v", err)
		os.Exit(1)
	}
}

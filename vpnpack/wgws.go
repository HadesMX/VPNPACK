// WireGuard WS propio (Go, solo stdlib): puente websocket ->
// UDP local de WireGuard, sin payload.
//
// Contrato fijo con la app:
//   - Handshake WebSocket GET a la ruta configurable (defecto
//     /wg) tras Nginx por el 443 (SNI y Host libres: este
//     servidor escucha SOLO en 127.0.0.1, puerto interno
//     defecto 10007, y Nginx es la puerta publica).
//   - Cabeceras del cliente: Host libre, Upgrade: websocket,
//     Sec-WebSocket-Key, User-Agent libre y el token secreto en
//     X-VPNPACK-Token. El token vive en un archivo del servidor
//     (defecto /etc/vpnpack/wgws.token, permisos 600) y se lee
//     en cada handshake, asi rotarlo surte efecto sin reiniciar.
//     Comparacion en tiempo constante.
//   - Respuesta 101 con Sec-WebSocket-Accept si viene
//     Sec-WebSocket-Key. Sin token, token malo, ruta distinta,
//     metodo distinto o sin Upgrade: 404 generico, igual que
//     una ruta que no existe.
//   - Tras el handshake, cada trama binaria websocket
//     enmascarada del cliente contiene exactamente un paquete
//     WireGuard (un datagrama UDP) y el servidor responde con
//     tramas binarias sin enmascarar, una por paquete WG de
//     vuelta. Un mensaje binario fragmentado se reensambla y
//     cuenta como un solo paquete. Ping se responde con pong
//     (mismo payload), pong se ignora y close cierra.
//   - Por cada conexion websocket se abre un socket UDP local
//     hacia 127.0.0.1:<puerto WG> (defecto 51820): WireGuard ve
//     un endpoint distinto por conexion y hace roaming al
//     reconectar, como con cualquier cliente UDP.
//   - Limites global y por IP real (X-Real-IP que Nginx
//     sobrescribe; como solo se escucha en 127.0.0.1, nadie mas
//     puede inyectarla), timeout de handshake y ping websocket
//     periodico del servidor para que Nginx no corte por
//     inactividad. Registro solo con conteos: nunca token, IP
//     ni paquetes.
//
// Uso:
//
//	wgws --port 10007 --ruta /wg \
//	     --token-file /etc/vpnpack/wgws.token [--dest-port 51820]
//	     [--max-global 128] [--max-ip 16]
//	     [--handshake-seg 10] [--ping-seg 30] [--idle-seg 0]
package main

import (
	"bufio"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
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
	// WebSocket (RFC 6455, subconjunto que usa el contrato).
	wsContinuacion = 0
	wsTexto        = 1
	wsBinario      = 2
	wsClose        = 8
	wsPing         = 9
	wsPong         = 10
	wsGUID         = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

	// Un paquete WG cabe en un datagrama UDP: payload maximo
	// 65507. Tramas/mensajes mas grandes no son WG y se cortan.
	maxPaqueteWG   = 65507
	maxCabeceras   = 16384
	tamanoBuffer   = 65536
	pingDefectoSeg = 30
)

func registrar(formato string, args ...interface{}) {
	// Solo conteos y estado: nunca token, IP ni paquetes.
	fmt.Fprintf(os.Stderr, "%s %s\n",
		time.Now().Format("2006-01-02 15:04:05"),
		fmt.Sprintf(formato, args...))
}

type config struct {
	port         int
	ruta         string
	tokenFile    string
	destPort     int
	maxGlobal    int
	maxIP        int
	handshakeSeg int
	pingSeg      int
	idleSeg      int // 0 = sin corte por inactividad
}

func configDefecto() config {
	return config{
		port:         10007,
		ruta:         "/wg",
		tokenFile:    "/etc/vpnpack/wgws.token",
		destPort:     51820,
		maxGlobal:    128,
		maxIP:        16,
		handshakeSeg: 10,
		pingSeg:      pingDefectoSeg,
		idleSeg:      0,
	}
}

// conexionUDP es el socket hacia WireGuard local. *net.UDPConn
// lo cumple; en pruebas se sustituye por un eco falso (el
// entorno de desarrollo puede bloquear UDP real).
type conexionUDP interface {
	Read([]byte) (int, error)
	Write([]byte) (int, error)
	Close() error
	SetReadDeadline(time.Time) error
}

type contadores struct {
	peticiones atomic.Int64
	rechazadas atomic.Int64
	aceptadas  atomic.Int64
	paquetesIn atomic.Int64 // cliente -> WireGuard
	paquetesOu atomic.Int64 // WireGuard -> cliente
}

type servidor struct {
	cfg config
	ct  contadores

	mu    sync.Mutex
	enUso int
	porIP map[string]int

	// abrirUDP se puede sustituir en pruebas (socket falso).
	abrirUDP func() (conexionUDP, error)
}

func nuevoServidor(cfg config) *servidor {
	srv := &servidor{cfg: cfg, porIP: make(map[string]int)}
	srv.abrirUDP = func() (conexionUDP, error) {
		destino := &net.UDPAddr{
			IP:   net.ParseIP("127.0.0.1"),
			Port: cfg.destPort,
		}
		return net.DialUDP("udp", nil, destino)
	}
	return srv
}

// reservar aplica los limites global y por IP.
func (srv *servidor) reservar(ip string) bool {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if srv.cfg.maxGlobal > 0 && srv.enUso >= srv.cfg.maxGlobal {
		return false
	}
	if srv.cfg.maxIP > 0 && srv.porIP[ip] >= srv.cfg.maxIP {
		return false
	}
	srv.enUso++
	srv.porIP[ip]++
	return true
}

func (srv *servidor) liberar(ip string) {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if srv.enUso > 0 {
		srv.enUso--
	}
	if srv.porIP[ip] <= 1 {
		delete(srv.porIP, ip)
	} else {
		srv.porIP[ip]--
	}
}

func leerToken(ruta string) string {
	datos, err := os.ReadFile(ruta)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(datos))
}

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
// websocket a la ruta propia con token; lo demas, 404 generico.
// Host y User-Agent son libres y no se miran.
func (srv *servidor) atenderWS(w http.ResponseWriter, r *http.Request) {
	srv.ct.peticiones.Add(1)
	tokenEsperado := leerToken(srv.cfg.tokenFile)
	tokenOK := tokenEsperado != "" && hmac.Equal(
		[]byte(r.Header.Get("X-VPNPACK-Token")),
		[]byte(tokenEsperado))
	if r.Method != http.MethodGet || r.URL.Path != srv.cfg.ruta ||
		!cabeceraContiene(r.Header.Get("Upgrade"), "websocket") ||
		!tokenOK {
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

	// El socket UDP se abre antes del 101: si WireGuard local
	// no esta, el cliente no recibe un handshake que luego muere
	// en silencio... en realidad DialUDP no comprueba que haya
	// nadie escuchando; solo reserva el puerto efimero local.
	udp, err := srv.abrirUDP()
	if err != nil {
		srv.ct.rechazadas.Add(1)
		return
	}
	defer udp.Close()

	var respuesta strings.Builder
	respuesta.WriteString("HTTP/1.1 101 Switching Protocols\r\n")
	respuesta.WriteString("Server: nginx\r\n")
	respuesta.WriteString("Date: " +
		time.Now().UTC().Format("Mon, 02 Jan 2006 15:04:05 GMT") + "\r\n")
	respuesta.WriteString("Upgrade: websocket\r\n")
	respuesta.WriteString("Connection: Upgrade\r\n")
	if clave := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key")); clave != "" {
		suma := sha1.Sum([]byte(clave + wsGUID))
		respuesta.WriteString("Sec-WebSocket-Accept: " +
			base64.StdEncoding.EncodeToString(suma[:]) + "\r\n")
	}
	respuesta.WriteString("\r\n")
	conn.SetWriteDeadline(time.Now().Add(
		time.Duration(srv.cfg.handshakeSeg) * time.Second))
	if _, err := io.WriteString(conn, respuesta.String()); err != nil {
		return
	}
	conn.SetWriteDeadline(time.Time{})
	srv.ct.aceptadas.Add(1)
	registrar("conexion aceptada (aceptadas %d, rechazadas %d)",
		srv.ct.aceptadas.Load(), srv.ct.rechazadas.Load())

	ws := &conexionWS{conn: conn, lector: bufer.Reader}
	srv.relevar(ws, udp)
	registrar("conexion cerrada (paquetes %d/%d)",
		srv.ct.paquetesIn.Load(), srv.ct.paquetesOu.Load())
}

// conexionWS son las tramas websocket de una conexion: leer
// mensajes binarios (uno = un paquete WG) y escribir tramas
// binarias sin enmascarar. La escritura es segura entre
// goroutines (relevo UDP, pong y ping periodico).
type conexionWS struct {
	conn   net.Conn
	lector *bufio.Reader

	muEscritura sync.Mutex
	cerrado     atomic.Bool
}

func (c *conexionWS) cerrar() {
	if c.cerrado.Swap(true) {
		return
	}
	c.escribirFrame(wsClose, nil)
	c.conn.Close()
}

// escribirFrame manda una trama sin mascara (servidor).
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

// leerFrame lee una trama del cliente (debe venir enmascarada)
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
		return false, 0, nil, fmt.Errorf("trama sin mascara")
	}
	if opcode >= wsClose && (!fin || longitud > 125) {
		return false, 0, nil, fmt.Errorf("trama de control invalida")
	}
	if longitud > maxPaqueteWG {
		return false, 0, nil, fmt.Errorf("trama demasiado grande")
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

// leerPaquete devuelve el siguiente mensaje binario completo
// (un paquete WG). Ping se responde con pong y close cierra,
// tambien entre fragmentos. Tramas de texto no son del contrato
// y cortan la conexion.
func (c *conexionWS) leerPaquete() ([]byte, error) {
	var mensaje []byte
	fragmentado := false
	for {
		fin, opcode, payload, err := c.leerFrame()
		if err != nil {
			return nil, err
		}
		switch opcode {
		case wsBinario:
			if fragmentado {
				return nil, fmt.Errorf("mensaje nuevo sin cerrar el fragmentado")
			}
			if fin {
				return payload, nil
			}
			fragmentado = true
			mensaje = append(mensaje[:0], payload...)
		case wsContinuacion:
			if !fragmentado {
				return nil, fmt.Errorf("continuacion sin mensaje")
			}
			mensaje = append(mensaje, payload...)
			if len(mensaje) > maxPaqueteWG {
				return nil, fmt.Errorf("mensaje demasiado grande")
			}
			if fin {
				return mensaje, nil
			}
		case wsPing:
			if err := c.escribirFrame(wsPong, payload); err != nil {
				return nil, err
			}
		case wsPong:
			// Ignorar (respuesta a nuestro ping periodico).
		case wsClose:
			if !c.cerrado.Swap(true) {
				c.escribirFrame(wsClose, payload)
			}
			c.conn.Close()
			return nil, io.EOF
		default:
			return nil, fmt.Errorf("opcode no soportado")
		}
	}
}

// relevar mueve datagramas entre el websocket y el socket UDP
// local hasta que un lado cierra. Cada mensaje binario es un
// datagrama y cada datagrama de vuelta es una trama binaria.
func (srv *servidor) relevar(ws *conexionWS, udp conexionUDP) {
	hecho := make(chan struct{})
	var unaVez sync.Once
	cerrarTodo := func() {
		unaVez.Do(func() {
			close(hecho)
			ws.cerrar()
			udp.Close()
		})
	}
	defer cerrarTodo()

	// WireGuard -> cliente.
	go func() {
		defer cerrarTodo()
		buf := make([]byte, tamanoBuffer)
		for {
			n, err := udp.Read(buf)
			if err != nil {
				return
			}
			if n == 0 {
				continue
			}
			// Copia: el buffer se reutiliza en la siguiente lectura.
			paquete := make([]byte, n)
			copy(paquete, buf[:n])
			if err := ws.escribirFrame(wsBinario, paquete); err != nil {
				return
			}
			srv.ct.paquetesOu.Add(1)
		}
	}()

	// Ping periodico: mantiene viva la conexion tras Nginx
	// (proxy_read_timeout) aunque WireGuard este en silencio.
	// No se exige pong: si la app no responde, la conexion solo
	// muere por error de escritura o por el idle si se configuro.
	if srv.cfg.pingSeg > 0 {
		go func() {
			reloj := time.NewTicker(
				time.Duration(srv.cfg.pingSeg) * time.Second)
			defer reloj.Stop()
			for {
				select {
				case <-hecho:
					return
				case <-reloj.C:
					if err := ws.escribirFrame(wsPing, nil); err != nil {
						cerrarTodo()
						return
					}
				}
			}
		}()
	}

	// Cliente -> WireGuard (este goroutine manda).
	for {
		if srv.cfg.idleSeg > 0 {
			ws.conn.SetReadDeadline(time.Now().Add(
				time.Duration(srv.cfg.idleSeg) * time.Second))
		}
		paquete, err := ws.leerPaquete()
		if err != nil {
			return
		}
		if len(paquete) == 0 {
			continue // WireGuard nunca manda paquetes vacios.
		}
		if _, err := udp.Write(paquete); err != nil {
			return
		}
		srv.ct.paquetesIn.Add(1)
	}
}

func (srv *servidor) servidorHTTP() *http.Server {
	return &http.Server{
		Addr: net.JoinHostPort("127.0.0.1",
			strconv.Itoa(srv.cfg.port)),
		Handler:           http.HandlerFunc(srv.atenderWS),
		ReadHeaderTimeout: time.Duration(srv.cfg.handshakeSeg) * time.Second,
		MaxHeaderBytes:    maxCabeceras,
	}
}

func main() {
	cfg := configDefecto()
	flag.IntVar(&cfg.port, "port", cfg.port, "puerto interno en 127.0.0.1")
	flag.StringVar(&cfg.ruta, "ruta", cfg.ruta, "ruta propia que deriva Nginx")
	flag.StringVar(&cfg.tokenFile, "token-file", cfg.tokenFile, "archivo del token")
	flag.IntVar(&cfg.destPort, "dest-port", cfg.destPort, "puerto UDP local de WireGuard")
	flag.IntVar(&cfg.maxGlobal, "max-global", cfg.maxGlobal, "limite global de conexiones")
	flag.IntVar(&cfg.maxIP, "max-ip", cfg.maxIP, "limite de conexiones por IP")
	flag.IntVar(&cfg.handshakeSeg, "handshake-seg", cfg.handshakeSeg, "timeout del handshake (s)")
	flag.IntVar(&cfg.pingSeg, "ping-seg", cfg.pingSeg, "ping websocket periodico (s, 0 = no)")
	flag.IntVar(&cfg.idleSeg, "idle-seg", cfg.idleSeg, "corte por inactividad (s, 0 = no)")
	flag.Parse()
	if !strings.HasPrefix(cfg.ruta, "/") {
		cfg.ruta = "/" + cfg.ruta
	}
	if cfg.port < 1 || cfg.port > 65535 ||
		cfg.destPort < 1 || cfg.destPort > 65535 {
		registrar("puerto invalido")
		os.Exit(1)
	}

	srv := nuevoServidor(cfg)
	registrar("escuchando en 127.0.0.1:%d ruta %s -> UDP 127.0.0.1:%d",
		cfg.port, cfg.ruta, cfg.destPort)
	if err := srv.servidorHTTP().ListenAndServe(); err != nil {
		registrar("no se pudo escuchar: %v", err)
		os.Exit(1)
	}
}

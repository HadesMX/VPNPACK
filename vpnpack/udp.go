// XUDP (Go, solo stdlib): tunel UDP directo multiplexado,
// sin SNI, sin Host y sin payload. Solo contrasena. Escucha
// directo en el puerto UDP publico (defecto 443, parece
// QUIC; XDNS queda aparte en 53/udp),
// sin Nginx.
//
// Contrato con el cliente (no cambiar sin cambiar la app):
//   - clave = SHA-256("XUDP1\0" + contrasena UTF-8).
//   - Saludo cliente->servidor (datagrama): "XU1" +
//     saltCliente(16) + HMAC-SHA256(clave,
//     "XUDP1"||saltCliente)(32). Contrasena mala: silencio
//     total, sin respuesta.
//   - Respuesta servidor: "XU2" + saltServidor(16) +
//     sessionID(8 aleatorio) + HMAC-SHA256(clave,
//     "XUDP2"||saltCliente||saltServidor||sessionID)(32).
//     Si el cliente repite el mismo saludo (misma direccion y
//     misma saltCliente, p. ej. porque se perdio la respuesta),
//     se reenvia la misma respuesta y la misma sesion.
//   - claveSesion = HMAC-SHA256(clave,
//     "session"||saltCliente||saltServidor);
//     claveC2S = HMAC(claveSesion, "c2s");
//     claveS2C = HMAC(claveSesion, "s2c").
//   - Datagrama de datos: sessionID(8) + contador(8 BE, unico
//     por direccion, empieza en 1) + AES-256-GCM(claveDireccion,
//     nonce=00000000||contador, AAD=sessionID||contador) de la
//     trama. Contadores repetidos se descartan (anti-replay).
//   - Trama en claro: tipo(1) + streamID(4 BE) + seq(4 BE) +
//     datos. Tipos: 1 OPEN (datos="host:puerto" UTF-8; IPv6
//     entre corchetes), 2 OPEN_OK, 3 OPEN_FAIL, 4 DATA,
//     5 ACK (seq = siguiente seq esperado acumulado del
//     stream), 6 CLOSE, 7 PING (streamID 0), 8 PONG. En las
//     tramas que no son DATA/ACK el seq va a 0.
//   - Fiabilidad: DATA con seq por stream desde 0; el receptor
//     reordena, descarta duplicados y manda ACK acumulado; el
//     emisor retransmite lo no confirmado tras ~600 ms con
//     contador de cifrado nuevo y el mismo seq. Ventana de
//     64 tramas o 256 KB sin confirmar por stream. El servidor
//     manda DATA de hasta 1200 bytes; acepta hasta 16384.
//   - Keepalive con PING del cliente; las sesiones expiran a
//     los ~120 s sin trafico. La direccion del cliente puede
//     cambiar (NAT/movil): se actualiza con cualquier datagrama
//     que descifre bien.
//   - La contrasena vive en un archivo del servidor (defecto
//     /etc/vpnpack/udp.pass, permisos 600, fuera del repo) y se
//     lee en cada saludo, asi cambiarla surte efecto en las
//     sesiones nuevas sin reiniciar.
//   - Destinos privados/loopback/link-local rechazados salvo
//     VPNPACK_ALLOW_PRIVATE=1 en el entorno (solo pruebas
//     locales; el panel nunca lo pone). Limites global, por IP
//     y de flujos.
//   - Registro sin secretos: solo conteos. Nunca contrasena,
//     IP ni destinos.
//
// Uso:
//
//	udp --ports 443 --pass-file /etc/vpnpack/udp.pass \
//	    [--max-global 128] [--max-ip 16] [--max-streams 64]
package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"flag"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const nombreProtocolo = "XUDP"

const (
	tramaOPEN     = 1
	tramaOPENOK   = 2
	tramaOPENFAIL = 3
	tramaDATA     = 4
	tramaACK      = 5
	tramaCLOSE    = 6
	tramaPING     = 7
	tramaPONG     = 8

	cabeceraTrama    = 9 // tipo 1B + streamID 4B + seq 4B
	maxDatosEnvio    = 1200
	maxDatosRecibo   = 16384
	tagGCM           = 16
	ventanaTramas    = 64
	ventanaBytes     = 256 << 10
	maxColaEscritura = 1 << 20 // DATA en cola hacia el destino
	timeoutSesion    = 120 * time.Second
	timeoutRetrans   = 600 * time.Millisecond
	timeoutEscritura = 30 * time.Second
	ventanaReplay    = 2048 // contadores anti-replay por sesion
)

func registrar(formato string, args ...interface{}) {
	// Solo conteos y estado: nunca contrasena, IP ni destinos.
	fmt.Fprintf(os.Stderr, "%s %s\n",
		time.Now().Format("2006-01-02 15:04:05"),
		fmt.Sprintf(formato, args...))
}

type config struct {
	ports          string
	bind           string
	passFile       string
	maxGlobal      int // sesiones
	maxIP          int // sesiones por IP
	maxStreams     int // flujos por sesion
	maxStreamsGlob int
	dialSegundos   int
	allowPrivate   bool // solo entorno, solo pruebas
}

func configDefecto() *config {
	return &config{
		ports:          "443",
		passFile:       "/etc/vpnpack/udp.pass",
		maxGlobal:      128,
		maxIP:          16,
		maxStreams:     64,
		maxStreamsGlob: 1024,
		dialSegundos:   10,
		allowPrivate:   os.Getenv("VPNPACK_ALLOW_PRIVATE") == "1",
	}
}

type contadores struct {
	saludos     atomic.Int64
	rechazados  atomic.Int64
	sesionesOK  atomic.Int64
	flujosOK    atomic.Int64
	flujosFallo atomic.Int64
	bytesSubida atomic.Int64
	bytesBajada atomic.Int64
}

// ---------------- Cripto del contrato ----------------

func leerContrasena(ruta string) string {
	datos, err := os.ReadFile(ruta)
	if err != nil {
		return ""
	}
	// Solo se quita el salto de linea final del archivo; la
	// contrasena puede llevar espacios.
	return strings.TrimRight(string(datos), "\r\n")
}

func claveDesdeContrasena(contrasena string) [32]byte {
	return sha256.Sum256([]byte("XUDP1\x00" + contrasena))
}

func hmacSHA256(clave []byte, partes ...[]byte) []byte {
	mac := hmac.New(sha256.New, clave)
	for _, parte := range partes {
		mac.Write(parte)
	}
	return mac.Sum(nil)
}

func nuevoGCM(clave []byte) (cipher.AEAD, error) {
	bloque, err := aes.NewCipher(clave)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(bloque)
}

// ---------------- Sesion y flujos ----------------

type tramaSinAck struct {
	datos       []byte
	ultimoEnvio time.Time
}

type flujo struct {
	id  uint32
	ses *sesion

	mu           sync.Mutex
	despertar    chan struct{} // senal de cambio de estado
	conn         net.Conn      // destino TCP (nil mientras conecta)
	conectando   bool
	cerrado      bool // no acepta mas DATA ni se lee del destino
	tumba        bool // CLOSE enviado; se retransmite un rato
	tumbaHasta   time.Time
	closeIntent  int
	closeUltimo  time.Time
	destinoEOF   bool
	cola         [][]byte // DATA en orden hacia el destino
	colaBytes    int
	recvNext     uint32 // siguiente seq esperado del cliente
	recvBuf      map[uint32][]byte
	recvBufBytes int
	nextSeq      uint32 // siguiente seq de DATA hacia el cliente
	sinAck       map[uint32]*tramaSinAck
	sinAckBytes  int
}

func (f *flujo) senalar() {
	select {
	case f.despertar <- struct{}{}:
	default:
	}
}

// emisorUDP es el socket de escucha por el que se responde
// (interfaz minima para poder probar sin red real).
type emisorUDP interface {
	WriteToUDP([]byte, *net.UDPAddr) (int, error)
}

type sesion struct {
	id  [8]byte
	srv *servidor

	mu          sync.Mutex // addr, conn, ultimoVisto, contador, replay
	addr        *net.UDPAddr
	conn        emisorUDP
	ultimoVisto time.Time
	contadorS2C uint64
	replayMax   uint64
	replayBits  []uint64
	replayInit  bool
	gcmC2S      cipher.AEAD
	gcmS2C      cipher.AEAD
	helloClave  string // direccion|saltCliente, para reenviar respuesta
	helloResp   []byte
	cerrada     bool

	muFlujos sync.Mutex
	flujos   map[uint32]*flujo
}

// enviarTrama cifra y manda una trama al cliente. El contador
// de cifrado es nuevo en cada datagrama, tambien en las
// retransmisiones (el seq de la trama no cambia).
func (s *sesion) enviarTrama(tipo byte, streamID, seq uint32, datos []byte) {
	plano := make([]byte, cabeceraTrama+len(datos))
	plano[0] = tipo
	binary.BigEndian.PutUint32(plano[1:5], streamID)
	binary.BigEndian.PutUint32(plano[5:9], seq)
	copy(plano[cabeceraTrama:], datos)

	s.mu.Lock()
	if s.cerrada {
		s.mu.Unlock()
		return
	}
	s.contadorS2C++
	contador := s.contadorS2C
	var contadorBytes [8]byte
	binary.BigEndian.PutUint64(contadorBytes[:], contador)
	nonce := make([]byte, 12) // 00000000 || contador
	copy(nonce[4:], contadorBytes[:])
	aad := make([]byte, 0, 16)
	aad = append(aad, s.id[:]...)
	aad = append(aad, contadorBytes[:]...)
	cifrado := s.gcmS2C.Seal(nil, nonce, plano, aad)
	datagrama := make([]byte, 0, 16+len(cifrado))
	datagrama = append(datagrama, s.id[:]...)
	datagrama = append(datagrama, contadorBytes[:]...)
	datagrama = append(datagrama, cifrado...)
	conn, addr := s.conn, s.addr
	s.mu.Unlock()

	if conn != nil && addr != nil {
		conn.WriteToUDP(datagrama, addr)
	}
	if tipo == tramaDATA {
		s.srv.ct.bytesBajada.Add(int64(len(datos)))
	}
}

// contadorValido marca el contador como visto (anti-replay).
// Devuelve false si ya se vio o es demasiado viejo.
func (s *sesion) contadorValido(contador uint64) bool {
	if contador == 0 {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.replayInit {
		s.replayInit = true
		s.replayMax = contador
		s.replayBits = make([]uint64, ventanaReplay/64)
		s.replayBits[0] = 1
		return true
	}
	if contador > s.replayMax {
		desplaza := contador - s.replayMax
		if desplaza >= ventanaReplay {
			for i := range s.replayBits {
				s.replayBits[i] = 0
			}
		} else {
			// Desplazar el mapa de bits hacia indices mayores:
			// el bit i representa replayMax-i.
			palabras := int(desplaza / 64)
			bits := uint(desplaza % 64)
			for i := len(s.replayBits) - 1; i >= 0; i-- {
				var v uint64
				if i-palabras >= 0 {
					v = s.replayBits[i-palabras] << bits
					if bits != 0 && i-palabras-1 >= 0 {
						v |= s.replayBits[i-palabras-1] >> (64 - bits)
					}
				}
				s.replayBits[i] = v
			}
		}
		s.replayMax = contador
		s.replayBits[0] |= 1
		return true
	}
	diferencia := s.replayMax - contador
	if diferencia >= ventanaReplay {
		return false
	}
	palabra := diferencia / 64
	bit := uint(diferencia % 64)
	if s.replayBits[palabra]&(1<<bit) != 0 {
		return false
	}
	s.replayBits[palabra] |= 1 << bit
	return true
}

func (s *sesion) buscarFlujo(id uint32) *flujo {
	s.muFlujos.Lock()
	defer s.muFlujos.Unlock()
	return s.flujos[id]
}

// ---------------- Servidor ----------------

type servidor struct {
	cfg *config
	ct  contadores

	mu         sync.Mutex
	sesiones   map[[8]byte]*sesion
	porSaludo  map[string]*sesion // direccion|saltCliente -> sesion
	flujosGlob atomic.Int64
}

func nuevoServidor(cfg *config) *servidor {
	return &servidor{
		cfg:       cfg,
		sesiones:  make(map[[8]byte]*sesion),
		porSaludo: make(map[string]*sesion),
	}
}

// quitarFlujo retira el flujo de la sesion (una sola vez) y lo
// cierra. Devuelve true si era el flujo registrado.
func (srv *servidor) quitarFlujo(s *sesion, f *flujo) bool {
	s.muFlujos.Lock()
	actual, ok := s.flujos[f.id]
	if !ok || actual != f {
		s.muFlujos.Unlock()
		return false
	}
	delete(s.flujos, f.id)
	s.muFlujos.Unlock()
	srv.flujosGlob.Add(-1)
	f.mu.Lock()
	f.cerrado = true
	conn := f.conn
	f.conn = nil
	f.cola, f.colaBytes = nil, 0
	f.recvBuf, f.recvBufBytes = nil, 0
	f.mu.Unlock()
	f.senalar()
	if conn != nil {
		conn.Close()
	}
	return true
}

func (srv *servidor) cerrarSesion(s *sesion) {
	s.mu.Lock()
	if s.cerrada {
		s.mu.Unlock()
		return
	}
	s.cerrada = true
	s.mu.Unlock()
	srv.mu.Lock()
	if srv.sesiones[s.id] == s {
		delete(srv.sesiones, s.id)
	}
	if srv.porSaludo[s.helloClave] == s {
		delete(srv.porSaludo, s.helloClave)
	}
	srv.mu.Unlock()
	s.muFlujos.Lock()
	flujos := make([]*flujo, 0, len(s.flujos))
	for _, f := range s.flujos {
		flujos = append(flujos, f)
	}
	s.muFlujos.Unlock()
	for _, f := range flujos {
		srv.quitarFlujo(s, f)
	}
}

// atenderSaludo procesa un datagrama "XU1"... Con contrasena
// mala (o sin contrasena en el servidor) silencio total.
func (srv *servidor) atenderSaludo(conn emisorUDP, addr *net.UDPAddr, datos []byte) {
	if len(datos) != 3+16+32 {
		srv.ct.rechazados.Add(1)
		return
	}
	saltCliente := datos[3:19]
	prueba := datos[19:51]
	contrasena := leerContrasena(srv.cfg.passFile)
	if contrasena == "" {
		srv.ct.rechazados.Add(1)
		return
	}
	clave := claveDesdeContrasena(contrasena)
	esperada := hmacSHA256(clave[:], []byte("XUDP1"), saltCliente)
	if !hmac.Equal(prueba, esperada) {
		srv.ct.rechazados.Add(1)
		return // silencio total, sin respuesta
	}
	srv.ct.saludos.Add(1)

	helloClave := addr.String() + "|" + string(saltCliente)
	srv.mu.Lock()
	if previa := srv.porSaludo[helloClave]; previa != nil {
		// Mismo saludo repetido: misma sesion, misma respuesta.
		srv.mu.Unlock()
		previa.mu.Lock()
		previa.addr, previa.conn = addr, conn
		previa.ultimoVisto = time.Now()
		resp := previa.helloResp
		previa.mu.Unlock()
		conn.WriteToUDP(resp, addr)
		return
	}
	// Limites global y por IP.
	if len(srv.sesiones) >= srv.cfg.maxGlobal {
		srv.mu.Unlock()
		srv.ct.rechazados.Add(1)
		return
	}
	ip := addr.IP.String()
	enIP := 0
	for _, otra := range srv.sesiones {
		otra.mu.Lock()
		if otra.addr != nil && otra.addr.IP.String() == ip {
			enIP++
		}
		otra.mu.Unlock()
	}
	if enIP >= srv.cfg.maxIP {
		srv.mu.Unlock()
		srv.ct.rechazados.Add(1)
		return
	}
	srv.mu.Unlock()

	saltServidor := make([]byte, 16)
	var sessionID [8]byte
	if _, err := rand.Read(saltServidor); err != nil {
		return
	}
	if _, err := rand.Read(sessionID[:]); err != nil {
		return
	}
	claveSesion := hmacSHA256(clave[:], []byte("session"), saltCliente, saltServidor)
	gcmC2S, err := nuevoGCM(hmacSHA256(claveSesion, []byte("c2s")))
	if err != nil {
		return
	}
	gcmS2C, err := nuevoGCM(hmacSHA256(claveSesion, []byte("s2c")))
	if err != nil {
		return
	}
	respuesta := make([]byte, 0, 3+16+8+32)
	respuesta = append(respuesta, "XU2"...)
	respuesta = append(respuesta, saltServidor...)
	respuesta = append(respuesta, sessionID[:]...)
	respuesta = append(respuesta,
		hmacSHA256(clave[:], []byte("XUDP2"), saltCliente, saltServidor, sessionID[:])...)

	s := &sesion{
		id:          sessionID,
		srv:         srv,
		addr:        addr,
		conn:        conn,
		ultimoVisto: time.Now(),
		gcmC2S:      gcmC2S,
		gcmS2C:      gcmS2C,
		helloClave:  helloClave,
		helloResp:   respuesta,
		flujos:      make(map[uint32]*flujo),
	}
	srv.mu.Lock()
	if _, existe := srv.sesiones[sessionID]; existe {
		srv.mu.Unlock()
		return // colision de sessionID: que reintente el saludo
	}
	srv.sesiones[sessionID] = s
	srv.porSaludo[helloClave] = s
	srv.mu.Unlock()
	srv.ct.sesionesOK.Add(1)
	conn.WriteToUDP(respuesta, addr)
}

// atenderDatos procesa un datagrama de datos de una sesion.
// Todo lo que no descifre o sea replay se descarta en silencio.
func (srv *servidor) atenderDatos(conn emisorUDP, addr *net.UDPAddr, datos []byte) {
	if len(datos) < 16+tagGCM+cabeceraTrama {
		return
	}
	var sessionID [8]byte
	copy(sessionID[:], datos[:8])
	contadorBytes := datos[8:16]
	contador := binary.BigEndian.Uint64(contadorBytes)
	srv.mu.Lock()
	s := srv.sesiones[sessionID]
	srv.mu.Unlock()
	if s == nil {
		return
	}
	nonce := make([]byte, 12)
	copy(nonce[4:], contadorBytes)
	aad := make([]byte, 0, 16)
	aad = append(aad, sessionID[:]...)
	aad = append(aad, contadorBytes...)
	plano, err := s.gcmC2S.Open(nil, nonce, datos[16:], aad)
	if err != nil {
		srv.ct.rechazados.Add(1)
		return
	}
	if !s.contadorValido(contador) {
		return // replay
	}
	s.mu.Lock()
	s.addr, s.conn = addr, conn // la direccion puede cambiar (NAT)
	s.ultimoVisto = time.Now()
	s.mu.Unlock()

	if len(plano) < cabeceraTrama {
		return
	}
	tipo := plano[0]
	streamID := binary.BigEndian.Uint32(plano[1:5])
	seq := binary.BigEndian.Uint32(plano[5:9])
	carga := plano[cabeceraTrama:]
	switch tipo {
	case tramaOPEN:
		srv.abrirFlujo(s, streamID, carga)
	case tramaDATA:
		if len(carga) > maxDatosRecibo {
			return
		}
		srv.ct.bytesSubida.Add(int64(len(carga)))
		srv.recibirData(s, streamID, seq, carga)
	case tramaACK:
		srv.recibirAck(s, streamID, seq)
	case tramaCLOSE:
		if f := s.buscarFlujo(streamID); f != nil {
			srv.quitarFlujo(s, f)
		}
	case tramaPING:
		s.enviarTrama(tramaPONG, 0, 0, carga)
	default:
		// OPEN_OK, OPEN_FAIL, PONG y desconocidos: ignorar.
	}
}

func (srv *servidor) atender(conn emisorUDP, addr *net.UDPAddr, datos []byte) {
	if len(datos) >= 3 && string(datos[:3]) == "XU1" {
		srv.atenderSaludo(conn, addr, datos)
		return
	}
	srv.atenderDatos(conn, addr, datos)
}

// ---------------- Flujos: apertura y destino ----------------

func dominioValido(dominio string) bool {
	if len(dominio) == 0 || len(dominio) > 253 {
		return false
	}
	for _, etiqueta := range strings.Split(dominio, ".") {
		if len(etiqueta) == 0 || len(etiqueta) > 63 ||
			etiqueta[0] == '-' || etiqueta[len(etiqueta)-1] == '-' {
			return false
		}
		for _, c := range etiqueta {
			ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
				(c >= '0' && c <= '9') || c == '-'
			if !ok {
				return false
			}
		}
	}
	return true
}

func ipPermitida(ip net.IP, permitirPrivadas bool) bool {
	if permitirPrivadas {
		return true
	}
	return !ip.IsLoopback() && !ip.IsPrivate() &&
		!ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast() &&
		!ip.IsMulticast() && !ip.IsUnspecified()
}

// conectarDestino resuelve (si es dominio) y marca al destino.
// Se marca a la IP ya filtrada, no al nombre, para que una
// segunda resolucion no cuele una IP privada.
func (srv *servidor) conectarDestino(host string, puerto int) (net.Conn, error) {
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
	marcador := &net.Dialer{}
	var ultimoErr error
	for _, ip := range ips {
		if !ipPermitida(ip, srv.cfg.allowPrivate) {
			continue
		}
		conn, err := marcador.DialContext(ctx, "tcp",
			net.JoinHostPort(ip.String(), strconv.Itoa(puerto)))
		if err == nil {
			return conn, nil
		}
		ultimoErr = err
		if ctx.Err() != nil {
			break
		}
	}
	if ultimoErr == nil {
		ultimoErr = fmt.Errorf("sin destino permitido")
	}
	return nil, ultimoErr
}

func (srv *servidor) abrirFlujo(s *sesion, streamID uint32, datos []byte) {
	host, puertoTexto, err := net.SplitHostPort(string(datos))
	puerto, errPuerto := strconv.Atoi(puertoTexto)
	if err != nil || errPuerto != nil || streamID == 0 ||
		puerto < 1 || puerto > 65535 ||
		(net.ParseIP(host) == nil && !dominioValido(host)) {
		srv.ct.flujosFallo.Add(1)
		s.enviarTrama(tramaOPENFAIL, streamID, 0, nil)
		return
	}
	s.muFlujos.Lock()
	if previo := s.flujos[streamID]; previo != nil {
		previo.mu.Lock()
		esTumba := previo.tumba
		abierto := !previo.conectando && !previo.cerrado
		previo.mu.Unlock()
		if !esTumba {
			s.muFlujos.Unlock()
			if abierto {
				// OPEN repetido (se perdio el OPEN_OK): reenviar.
				s.enviarTrama(tramaOPENOK, streamID, 0, nil)
			}
			return
		}
		// La tumba de un flujo anterior no bloquea reabrir el id.
		delete(s.flujos, streamID)
		srv.flujosGlob.Add(-1)
	}
	if len(s.flujos) >= srv.cfg.maxStreams {
		s.muFlujos.Unlock()
		srv.ct.flujosFallo.Add(1)
		s.enviarTrama(tramaOPENFAIL, streamID, 0, nil)
		return
	}
	if srv.flujosGlob.Add(1) > int64(srv.cfg.maxStreamsGlob) {
		srv.flujosGlob.Add(-1)
		s.muFlujos.Unlock()
		srv.ct.flujosFallo.Add(1)
		s.enviarTrama(tramaOPENFAIL, streamID, 0, nil)
		return
	}
	f := &flujo{
		id:         streamID,
		ses:        s,
		despertar:  make(chan struct{}, 1),
		conectando: true,
		recvBuf:    make(map[uint32][]byte),
		sinAck:     make(map[uint32]*tramaSinAck),
	}
	s.flujos[streamID] = f
	s.muFlujos.Unlock()

	go srv.escribirDestino(s, f)
	go func() {
		conn, err := srv.conectarDestino(host, puerto)
		if err != nil {
			srv.ct.flujosFallo.Add(1)
			if srv.quitarFlujo(s, f) {
				s.enviarTrama(tramaOPENFAIL, streamID, 0, nil)
			}
			return
		}
		f.mu.Lock()
		if f.cerrado {
			f.mu.Unlock()
			conn.Close()
			return
		}
		f.conn = conn
		f.conectando = false
		f.mu.Unlock()
		f.senalar()
		srv.ct.flujosOK.Add(1)
		s.enviarTrama(tramaOPENOK, streamID, 0, nil)
		srv.leerDestino(s, f, conn)
	}()
}

// escribirDestino vuelca en orden la cola de DATA hacia el
// destino TCP (tambien la que llego mientras conectaba).
func (srv *servidor) escribirDestino(s *sesion, f *flujo) {
	for {
		f.mu.Lock()
		for !f.cerrado && (f.conn == nil || len(f.cola) == 0) {
			f.mu.Unlock()
			<-f.despertar
			f.mu.Lock()
		}
		if f.cerrado {
			f.mu.Unlock()
			return
		}
		trozo := f.cola[0]
		f.cola = f.cola[1:]
		f.colaBytes -= len(trozo)
		conn := f.conn
		f.mu.Unlock()
		conn.SetWriteDeadline(time.Now().Add(timeoutEscritura))
		_, err := conn.Write(trozo)
		conn.SetWriteDeadline(time.Time{})
		if err != nil {
			if srv.quitarFlujo(s, f) {
				s.enviarTrama(tramaCLOSE, f.id, 0, nil)
			}
			return
		}
	}
}

// leerDestino pasa la bajada del destino a tramas DATA fiables
// respetando la ventana sin confirmar; al EOF espera a que el
// cliente confirme todo antes de mandar CLOSE (o lo hace el
// reloj si ya no queda nada sin confirmar).
func (srv *servidor) leerDestino(s *sesion, f *flujo, conn net.Conn) {
	buf := make([]byte, maxDatosEnvio)
	for {
		n, err := conn.Read(buf)
		if n > 0 {
			datos := append([]byte(nil), buf[:n]...)
			if !srv.enviarData(s, f, datos) {
				return
			}
		}
		if err != nil {
			f.mu.Lock()
			f.destinoEOF = true
			quedan := len(f.sinAck)
			f.mu.Unlock()
			if quedan == 0 {
				srv.cerrarConClose(s, f)
			}
			return
		}
	}
}

// enviarData asigna seq, guarda la trama sin confirmar y la
// manda, esperando ventana libre. False si el flujo se cerro.
func (srv *servidor) enviarData(s *sesion, f *flujo, datos []byte) bool {
	for {
		f.mu.Lock()
		if f.cerrado {
			f.mu.Unlock()
			return false
		}
		if len(f.sinAck) < ventanaTramas &&
			f.sinAckBytes+len(datos) <= ventanaBytes {
			seq := f.nextSeq
			f.nextSeq++
			f.sinAck[seq] = &tramaSinAck{datos: datos, ultimoEnvio: time.Now()}
			f.sinAckBytes += len(datos)
			f.mu.Unlock()
			s.enviarTrama(tramaDATA, f.id, seq, datos)
			return true
		}
		f.mu.Unlock()
		select {
		case <-f.despertar:
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// cerrarConClose manda CLOSE y deja el flujo como tumba un
// rato para retransmitirlo si se pierde; el cliente puede
// reabrir el mismo streamID o confirmar con su CLOSE.
func (srv *servidor) cerrarConClose(s *sesion, f *flujo) {
	f.mu.Lock()
	if f.tumba || f.cerrado {
		f.mu.Unlock()
		return
	}
	f.tumba = true
	f.cerrado = true
	f.tumbaHasta = time.Now().Add(10 * time.Second)
	f.closeIntent = 1
	f.closeUltimo = time.Now()
	conn := f.conn
	f.conn = nil
	f.mu.Unlock()
	f.senalar()
	if conn != nil {
		conn.Close()
	}
	s.enviarTrama(tramaCLOSE, f.id, 0, nil)
}

// recibirData reordena y descarta duplicados; entrega en orden
// a la cola del destino y responde ACK acumulado.
func (srv *servidor) recibirData(s *sesion, streamID, seq uint32, datos []byte) {
	f := s.buscarFlujo(streamID)
	if f == nil {
		s.enviarTrama(tramaCLOSE, streamID, 0, nil)
		return
	}
	f.mu.Lock()
	if f.cerrado {
		f.mu.Unlock()
		return
	}
	desbordado := false
	if seq == f.recvNext {
		desbordado = !f.encolarLocked(datos)
		f.recvNext++
		for {
			siguiente, ok := f.recvBuf[f.recvNext]
			if !ok {
				break
			}
			delete(f.recvBuf, f.recvNext)
			f.recvBufBytes -= len(siguiente)
			if !f.encolarLocked(siguiente) {
				desbordado = true
			}
			f.recvNext++
		}
	} else if seq > f.recvNext && seq-f.recvNext < ventanaTramas {
		if _, dup := f.recvBuf[seq]; !dup &&
			f.recvBufBytes+len(datos) <= ventanaBytes {
			f.recvBuf[seq] = append([]byte(nil), datos...)
			f.recvBufBytes += len(datos)
		}
	}
	// seq < recvNext: duplicado, solo se re-confirma.
	ack := f.recvNext
	f.mu.Unlock()
	f.senalar()
	if desbordado {
		// El destino no traga y la cola se lleno: cerrar flujo.
		if srv.quitarFlujo(s, f) {
			s.enviarTrama(tramaCLOSE, streamID, 0, nil)
		}
		return
	}
	s.enviarTrama(tramaACK, streamID, ack, nil)
}

// encolarLocked anade datos en orden a la cola del destino.
// Con f.mu tomado. False si la cola pasa del limite.
func (f *flujo) encolarLocked(datos []byte) bool {
	if f.colaBytes+len(datos) > maxColaEscritura {
		return false
	}
	f.cola = append(f.cola, append([]byte(nil), datos...))
	f.colaBytes += len(datos)
	return true
}

func (srv *servidor) recibirAck(s *sesion, streamID, ack uint32) {
	f := s.buscarFlujo(streamID)
	if f == nil {
		return
	}
	f.mu.Lock()
	for seq, trama := range f.sinAck {
		if seq < ack {
			f.sinAckBytes -= len(trama.datos)
			delete(f.sinAck, seq)
		}
	}
	cerrar := f.destinoEOF && len(f.sinAck) == 0 && !f.tumba && !f.cerrado
	f.mu.Unlock()
	f.senalar()
	if cerrar {
		srv.cerrarConClose(s, f)
	}
}

// reloj retransmite DATA sin confirmar tras ~600 ms, repite
// CLOSE de las tumbas, retira tumbas vencidas y expira
// sesiones sin trafico (~120 s).
func (srv *servidor) reloj() {
	reloj := time.NewTicker(200 * time.Millisecond)
	defer reloj.Stop()
	for ahora := range reloj.C {
		srv.mu.Lock()
		sesiones := make([]*sesion, 0, len(srv.sesiones))
		for _, s := range srv.sesiones {
			sesiones = append(sesiones, s)
		}
		srv.mu.Unlock()
		for _, s := range sesiones {
			s.mu.Lock()
			expirada := ahora.Sub(s.ultimoVisto) > timeoutSesion
			s.mu.Unlock()
			if expirada {
				srv.cerrarSesion(s)
				continue
			}
			s.muFlujos.Lock()
			flujos := make([]*flujo, 0, len(s.flujos))
			for _, f := range s.flujos {
				flujos = append(flujos, f)
			}
			s.muFlujos.Unlock()
			for _, f := range flujos {
				srv.revisarFlujo(s, f, ahora)
			}
		}
	}
}

func (srv *servidor) revisarFlujo(s *sesion, f *flujo, ahora time.Time) {
	type reenvio struct {
		seq   uint32
		datos []byte
	}
	var reenvios []reenvio
	f.mu.Lock()
	if f.tumba {
		if ahora.After(f.tumbaHasta) {
			f.mu.Unlock()
			srv.quitarFlujo(s, f)
			return
		}
		if f.closeIntent < 5 && ahora.Sub(f.closeUltimo) >= timeoutRetrans {
			f.closeIntent++
			f.closeUltimo = ahora
			f.mu.Unlock()
			s.enviarTrama(tramaCLOSE, f.id, 0, nil)
			return
		}
		f.mu.Unlock()
		return
	}
	for seq, trama := range f.sinAck {
		if ahora.Sub(trama.ultimoEnvio) >= timeoutRetrans {
			trama.ultimoEnvio = ahora
			reenvios = append(reenvios, reenvio{seq, trama.datos})
		}
	}
	cerrar := f.destinoEOF && len(f.sinAck) == 0 && !f.cerrado
	f.mu.Unlock()
	for _, r := range reenvios {
		s.enviarTrama(tramaDATA, f.id, r.seq, r.datos)
	}
	if cerrar {
		srv.cerrarConClose(s, f)
	}
}

func parsePuertos(texto string) ([]int, bool) {
	vistos := map[int]bool{}
	var puertos []int
	for _, parte := range strings.Split(texto, ",") {
		parte = strings.TrimSpace(parte)
		n, err := strconv.Atoi(parte)
		if err != nil || n < 1 || n > 65535 || vistos[n] {
			return nil, false
		}
		vistos[n] = true
		puertos = append(puertos, n)
	}
	return puertos, len(puertos) > 0
}

func main() {
	cfg := configDefecto()
	flag.StringVar(&cfg.ports, "ports", cfg.ports, "puertos UDP publicos XUDP directos, separados por coma")
	flag.StringVar(&cfg.bind, "bind", cfg.bind, "direccion de escucha (vacio = todas)")
	flag.StringVar(&cfg.passFile, "pass-file", cfg.passFile, "archivo de la contrasena")
	flag.IntVar(&cfg.maxGlobal, "max-global", cfg.maxGlobal, "limite global de sesiones")
	flag.IntVar(&cfg.maxIP, "max-ip", cfg.maxIP, "limite de sesiones por IP")
	flag.IntVar(&cfg.maxStreams, "max-streams", cfg.maxStreams, "flujos maximos por sesion")
	flag.IntVar(&cfg.maxStreamsGlob, "max-streams-global", cfg.maxStreamsGlob, "flujos maximos globales")
	flag.IntVar(&cfg.dialSegundos, "dial-timeout", cfg.dialSegundos, "segundos para conectar al destino")
	flag.Parse()
	puertos, okPuertos := parsePuertos(cfg.ports)
	if !okPuertos || cfg.maxGlobal < 1 || cfg.maxIP < 1 ||
		cfg.maxStreams < 1 || cfg.passFile == "" {
		registrar("configuracion invalida")
		os.Exit(1)
	}

	srv := nuevoServidor(cfg)
	var escuchas []*net.UDPConn
	for _, puerto := range puertos {
		direccion, err := net.ResolveUDPAddr("udp",
			net.JoinHostPort(cfg.bind, strconv.Itoa(puerto)))
		if err != nil {
			registrar("direccion invalida: %v", err)
			os.Exit(1)
		}
		escucha, err := net.ListenUDP("udp", direccion)
		if err != nil {
			registrar("no se pudo escuchar en %d/udp: %v", puerto, err)
			for _, e := range escuchas {
				e.Close()
			}
			os.Exit(1)
		}
		escucha.SetReadBuffer(1 << 20)
		escuchas = append(escuchas, escucha)
	}
	go srv.reloj()
	// Conteos cada minuto; sin contrasena, IP ni destinos.
	go func() {
		reloj := time.NewTicker(time.Minute)
		defer reloj.Stop()
		for range reloj.C {
			srv.mu.Lock()
			activas := len(srv.sesiones)
			srv.mu.Unlock()
			registrar("conteos saludos=%d rechazados=%d sesiones=%d activas=%d "+
				"flujos=%d flujos_ok=%d flujos_fallo=%d subida=%d bajada=%d",
				srv.ct.saludos.Load(), srv.ct.rechazados.Load(),
				srv.ct.sesionesOK.Load(), activas,
				srv.flujosGlob.Load(), srv.ct.flujosOK.Load(),
				srv.ct.flujosFallo.Load(), srv.ct.bytesSubida.Load(),
				srv.ct.bytesBajada.Load())
		}
	}()
	for _, escucha := range escuchas {
		registrar("%s escuchando en %s/udp", nombreProtocolo, escucha.LocalAddr())
		go func(escucha *net.UDPConn) {
			buf := make([]byte, 65535)
			for {
				n, addr, err := escucha.ReadFromUDP(buf)
				if err != nil {
					continue
				}
				// En orden por socket: OPEN antes que su DATA.
				// Nada aqui bloquea: marcar al destino y
				// escribir en el van en goroutines.
				srv.atender(escucha, addr, buf[:n])
			}
		}(escucha)
	}
	select {}
}

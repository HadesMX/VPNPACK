// XDNS (Go, solo stdlib): tunel propio dentro de consultas
// DNS TXT. Escucha UDP 53 y exige un dominio cuyo registro NS
// apunte a este servidor (el panel lo pide; sin dominio no se
// instala). Sin SNI, sin Host y sin payload: solo contrasena
// y dominio. Es lento por diseno: una trama por consulta.
//
// Contrato con el cliente (no cambiar sin cambiar la app):
//   - clave = SHA-256("XDNS1\0" + contrasena UTF-8).
//   - El cliente manda consultas DNS TXT (clase IN) al resolver
//     que elija. qname = etiquetas base32 (RFC 4648 en
//     minusculas, sin padding, etiquetas de hasta 63) de:
//     sessionID(4) + contador(4 BE) + AES-256-GCM(clave,
//     nonce=sessionID(4)||00000000||contador32(4 BE),
//     AAD=sessionID||contador32) de la trama; despues "." +
//     dominio. El qname completo no pasa de 253 caracteres.
//     El sessionID lo elige el cliente al azar en cada sesion
//     (4 bytes) y su contador empieza en 1 y nunca se repite
//     dentro de la sesion. El servidor acepta el qname en
//     mayusculas o minusculas (los resolvers pueden cambiar el
//     caso, 0x20) y lo pasa a minusculas antes de decodificar.
//   - Respuesta TXT (TTL 0, para que el resolver no la cachee):
//     strings base32 del mismo formato, con el mismo sessionID
//     y contador propio del servidor desde 1, siempre creciente
//     dentro de la sesion. Una trama por respuesta: la de bajada
//     pendiente (DATA/ACK/OPEN_OK/OPEN_FAIL/CLOSE/PONG) o PAD si
//     no hay nada. La respuesta codificada no pasa de ~1000
//     bytes: el servidor manda DATA de hasta 512 bytes (872
//     caracteres base32). El contador 0 queda reservado como
//     "respuesta vacia/sin datos" y el servidor no lo usa: sin
//     datos responde una trama PAD cifrada con su contador
//     normal, para no reutilizar nunca un nonce.
//   - Trama en claro: tipo(1) + streamID(4 BE) + seq(4 BE) +
//     datos. Tipos: 0 PAD, 1 OPEN (datos="host:puerto" UTF-8;
//     IPv6 entre corchetes), 2 OPEN_OK, 3 OPEN_FAIL, 4 DATA,
//     5 ACK (seq = siguiente seq esperado acumulado del
//     stream), 6 CLOSE, 7 PING (streamID 0), 8 PONG. En las
//     tramas que no son DATA/ACK el seq va a 0.
//   - Primer contacto: una trama que descifra bien (OPEN o
//     PING segun el contrato; el servidor tambien acepta PAD)
//     crea la sesion con ese sessionID. Si no descifra, la
//     respuesta es NXDOMAIN generico, sin filtrar nada. Fuera
//     del dominio: REFUSED. QTYPE distinto de TXT dentro del
//     dominio: respuesta vacia (NODATA).
//   - El cliente hace polling con PING/PAD cuando no hay
//     subida; cada consulta trae una trama de subida y se lleva
//     una de bajada. Una consulta repetida exacta (mismo
//     contador y mismo cifrado, p. ej. reintento del resolver)
//     no se reprocesa, pero si se responde. Contador repetido
//     con otro cifrado: NXDOMAIN.
//   - Fiabilidad igual que XUDP: DATA con seq por stream desde
//     0, reordenar y descartar duplicados, ACK acumulado,
//     ventana de 64 tramas o 256 KB por stream y retransmision
//     por timeout en ambos lados. El servidor reenvia el DATA
//     no confirmado tras ~1.5 s en los polls siguientes (mas
//     despacio que XUDP: el resolver anade latencia) y repite
//     la ultima trama de control hasta 3 veces si no hay nada
//     mas que mandar, por si la respuesta se perdio; el cliente
//     descarta duplicados de control. Los ACK se juntan: solo
//     viaja el ultimo por stream.
//   - Las sesiones expiran a los ~180 s sin consultas.
//   - La contrasena vive en un archivo del servidor (defecto
//     /etc/vpnpack/dns.pass, permisos 600, fuera del repo) y se
//     lee en cada consulta, asi cambiarla surte efecto sin
//     reiniciar (las sesiones con la anterior dejan de
//     descifrar y expiran).
//   - Destinos privados/loopback/link-local rechazados salvo
//     VPNPACK_ALLOW_PRIVATE=1 en el entorno (solo pruebas
//     locales; el panel nunca lo pone). Limites global, por IP
//     de origen (ojo: la IP es la del resolver, no la del
//     cliente) y de flujos.
//   - Registro sin secretos: solo conteos. Nunca contrasena,
//     IP, qnames ni destinos.
//
// Uso:
//
//	dns --port 53 --domain t.ejemplo.com \
//	    --pass-file /etc/vpnpack/dns.pass \
//	    [--max-global 128] [--max-ip 64] [--max-streams 32]
package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base32"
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

const nombreProtocolo = "XDNS"

const (
	tramaPAD      = 0
	tramaOPEN     = 1
	tramaOPENOK   = 2
	tramaOPENFAIL = 3
	tramaDATA     = 4
	tramaACK      = 5
	tramaCLOSE    = 6
	tramaPING     = 7
	tramaPONG     = 8

	cabeceraTrama    = 9 // tipo 1B + streamID 4B + seq 4B
	maxDatosEnvio    = 512
	maxDatosRecibo   = 1024
	tagGCM           = 16
	ventanaTramas    = 64
	ventanaBytes     = 256 << 10
	maxColaEscritura = 1 << 20
	maxColaControl   = 64
	timeoutSesion    = 180 * time.Second
	timeoutRetrans   = 1500 * time.Millisecond
	timeoutEscritura = 30 * time.Second
	ventanaReplay    = 1024 // contadores del cliente por sesion
)

var base32SinPadding = base32.StdEncoding.WithPadding(base32.NoPadding)

func registrar(formato string, args ...interface{}) {
	// Solo conteos y estado: nunca contrasena, IP ni destinos.
	fmt.Fprintf(os.Stderr, "%s %s\n",
		time.Now().Format("2006-01-02 15:04:05"),
		fmt.Sprintf(formato, args...))
}

type config struct {
	port           int
	bind           string
	domain         string
	passFile       string
	maxGlobal      int // sesiones
	maxIP          int // sesiones por IP de origen (resolver)
	maxStreams     int // flujos por sesion
	maxStreamsGlob int
	dialSegundos   int
	allowPrivate   bool // solo entorno, solo pruebas
}

func configDefecto() *config {
	return &config{
		port:           53,
		passFile:       "/etc/vpnpack/dns.pass",
		maxGlobal:      128,
		maxIP:          64,
		maxStreams:     32,
		maxStreamsGlob: 512,
		dialSegundos:   10,
		allowPrivate:   os.Getenv("VPNPACK_ALLOW_PRIVATE") == "1",
	}
}

type contadores struct {
	consultas   atomic.Int64
	rechazadas  atomic.Int64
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
	return strings.TrimRight(string(datos), "\r\n")
}

func claveDesdeContrasena(contrasena string) [32]byte {
	return sha256.Sum256([]byte("XDNS1\x00" + contrasena))
}

func nuevoGCM(clave []byte) (cipher.AEAD, error) {
	bloque, err := aes.NewCipher(clave)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(bloque)
}

// cifrarTrama arma sessionID||contador||AES-GCM(trama) con el
// nonce y AAD del contrato.
func cifrarTrama(gcm cipher.AEAD, sessionID [4]byte, contador uint32, plano []byte) []byte {
	var contadorBytes [4]byte
	binary.BigEndian.PutUint32(contadorBytes[:], contador)
	nonce := make([]byte, 12) // sessionID || 00000000 || contador32
	copy(nonce[:4], sessionID[:])
	copy(nonce[8:], contadorBytes[:])
	aad := make([]byte, 0, 8)
	aad = append(aad, sessionID[:]...)
	aad = append(aad, contadorBytes[:]...)
	salida := make([]byte, 0, 8+len(plano)+tagGCM)
	salida = append(salida, sessionID[:]...)
	salida = append(salida, contadorBytes[:]...)
	return gcm.Seal(salida, nonce, plano, aad)
}

func descifrarTrama(gcm cipher.AEAD, crudo []byte) (sessionID [4]byte, contador uint32, plano []byte, ok bool) {
	if len(crudo) < 8+tagGCM+cabeceraTrama {
		return sessionID, 0, nil, false
	}
	copy(sessionID[:], crudo[:4])
	contadorBytes := crudo[4:8]
	contador = binary.BigEndian.Uint32(contadorBytes)
	nonce := make([]byte, 12)
	copy(nonce[:4], sessionID[:])
	copy(nonce[8:], contadorBytes)
	aad := make([]byte, 0, 8)
	aad = append(aad, sessionID[:]...)
	aad = append(aad, contadorBytes...)
	plano, err := gcm.Open(nil, nonce, crudo[8:], aad)
	if err != nil {
		return sessionID, 0, nil, false
	}
	return sessionID, contador, plano, true
}

// ---------------- Sesion y flujos ----------------

type tramaSinAck struct {
	datos       []byte
	enviada     bool
	ultimoEnvio time.Time
}

type tramaControl struct {
	tipo     byte
	streamID uint32
	seq      uint32
	datos    []byte
}

type flujo struct {
	id  uint32
	ses *sesion

	mu           sync.Mutex
	despertar    chan struct{}
	conn         net.Conn
	conectando   bool
	cerrado      bool
	tumba        bool // CLOSE encolado; se retira tras un rato
	tumbaHasta   time.Time
	destinoEOF   bool
	cola         [][]byte
	colaBytes    int
	recvNext     uint32
	recvBuf      map[uint32][]byte
	recvBufBytes int
	nextSeq      uint32
	sinAck       map[uint32]*tramaSinAck
	sinAckBytes  int
}

func (f *flujo) senalar() {
	select {
	case f.despertar <- struct{}{}:
	default:
	}
}

type sesion struct {
	id  [4]byte
	srv *servidor

	mu            sync.Mutex // contador, replay, control, ultimoVisto, ip
	ipOrigen      string
	ultimoVisto   time.Time
	contadorS     uint32 // contador del servidor, desde 1
	gcm           cipher.AEAD
	replayMax     uint32
	replayBits    []uint64
	replayInit    bool
	ultimoCliente uint32   // ultimo contador del cliente procesado
	ultimoHash    [32]byte // hash de su cifrado (consulta repetida)
	hayUltimo     bool
	colaControl   []tramaControl
	ultimoControl *tramaControl
	controlVeces  int
	cerrada       bool

	muFlujos sync.Mutex
	flujos   map[uint32]*flujo
}

// encolarControl guarda una trama de control para la proxima
// respuesta. Los ACK y PONG se juntan (solo el ultimo); si la
// cola se llena se descarta lo mas viejo que no sea CLOSE.
func (s *sesion) encolarControl(tipo byte, streamID, seq uint32, datos []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if tipo == tramaACK || tipo == tramaPONG {
		for i := range s.colaControl {
			if s.colaControl[i].tipo == tipo &&
				s.colaControl[i].streamID == streamID {
				s.colaControl[i].seq = seq
				s.colaControl[i].datos = datos
				return
			}
		}
	}
	if len(s.colaControl) >= maxColaControl {
		for i := range s.colaControl {
			if s.colaControl[i].tipo != tramaCLOSE {
				s.colaControl = append(s.colaControl[:i], s.colaControl[i+1:]...)
				break
			}
		}
		if len(s.colaControl) >= maxColaControl {
			return
		}
	}
	s.colaControl = append(s.colaControl, tramaControl{tipo, streamID, seq, datos})
}

// contadorClienteValido marca el contador del cliente como
// visto. False si ya se vio (replay) o es demasiado viejo.
func (s *sesion) contadorClienteValido(contador uint32) bool {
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

// siguienteTrama elige la trama de bajada para esta respuesta:
// 1) DATA no confirmado vencido (retransmision), 2) control
// urgente (OPEN_OK/OPEN_FAIL/CLOSE), 3) DATA nuevo,
// 4) ACK/PONG, 5) repetir la ultima de control (hasta 3
// veces, por si la respuesta anterior se perdio), 6) PAD.
func (s *sesion) siguienteTrama(ahora time.Time) tramaControl {
	s.muFlujos.Lock()
	flujos := make([]*flujo, 0, len(s.flujos))
	for _, f := range s.flujos {
		flujos = append(flujos, f)
	}
	s.muFlujos.Unlock()

	// 1) Retransmision: el DATA sin confirmar mas viejo vencido.
	var reenvio *tramaControl
	var reenvioDesde time.Time
	for _, f := range flujos {
		f.mu.Lock()
		for seq, trama := range f.sinAck {
			if trama.enviada && ahora.Sub(trama.ultimoEnvio) >= timeoutRetrans &&
				(reenvio == nil || trama.ultimoEnvio.Before(reenvioDesde)) {
				trama.ultimoEnvio = ahora
				reenvioDesde = trama.ultimoEnvio
				copia := tramaControl{tramaDATA, f.id, seq, trama.datos}
				reenvio = &copia
			}
		}
		f.mu.Unlock()
	}
	if reenvio != nil {
		return *reenvio
	}

	// 2) Control urgente, en orden de llegada.
	s.mu.Lock()
	for i := range s.colaControl {
		tipo := s.colaControl[i].tipo
		if tipo == tramaOPENOK || tipo == tramaOPENFAIL || tipo == tramaCLOSE {
			trama := s.colaControl[i]
			s.colaControl = append(s.colaControl[:i], s.colaControl[i+1:]...)
			s.ultimoControl, s.controlVeces = &trama, 1
			s.mu.Unlock()
			return trama
		}
	}
	s.mu.Unlock()

	// 3) DATA nuevo: el seq sin enviar mas bajo de algun flujo.
	for _, f := range flujos {
		f.mu.Lock()
		var mejor *tramaControl
		for seq, trama := range f.sinAck {
			if !trama.enviada && (mejor == nil || seq < mejor.seq) {
				copia := tramaControl{tramaDATA, f.id, seq, trama.datos}
				mejor = &copia
			}
		}
		if mejor != nil {
			trama := f.sinAck[mejor.seq]
			trama.enviada = true
			trama.ultimoEnvio = ahora
			f.mu.Unlock()
			return *mejor
		}
		f.mu.Unlock()
	}

	// 4) ACK/PONG encolados.
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.colaControl) > 0 {
		trama := s.colaControl[0]
		s.colaControl = s.colaControl[1:]
		s.ultimoControl, s.controlVeces = &trama, 1
		return trama
	}
	// 5) Repetir la ultima de control por si se perdio.
	if s.ultimoControl != nil && s.controlVeces < 3 {
		s.controlVeces++
		return *s.ultimoControl
	}
	// 6) Nada pendiente.
	return tramaControl{tipo: tramaPAD}
}

// ---------------- Servidor ----------------

type servidor struct {
	cfg *config
	ct  contadores

	mu         sync.Mutex
	sesiones   map[[4]byte]*sesion
	flujosGlob atomic.Int64
}

func nuevoServidor(cfg *config) *servidor {
	return &servidor{cfg: cfg, sesiones: make(map[[4]byte]*sesion)}
}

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
		s.encolarControl(tramaOPENFAIL, streamID, 0, nil)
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
				s.encolarControl(tramaOPENOK, streamID, 0, nil)
			}
			return
		}
		delete(s.flujos, streamID)
		srv.flujosGlob.Add(-1)
	}
	if len(s.flujos) >= srv.cfg.maxStreams {
		s.muFlujos.Unlock()
		srv.ct.flujosFallo.Add(1)
		s.encolarControl(tramaOPENFAIL, streamID, 0, nil)
		return
	}
	if srv.flujosGlob.Add(1) > int64(srv.cfg.maxStreamsGlob) {
		srv.flujosGlob.Add(-1)
		s.muFlujos.Unlock()
		srv.ct.flujosFallo.Add(1)
		s.encolarControl(tramaOPENFAIL, streamID, 0, nil)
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
				s.encolarControl(tramaOPENFAIL, streamID, 0, nil)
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
		s.encolarControl(tramaOPENOK, streamID, 0, nil)
		srv.leerDestino(s, f, conn)
	}()
}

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
				s.encolarControl(tramaCLOSE, f.id, 0, nil)
			}
			return
		}
	}
}

func (srv *servidor) leerDestino(s *sesion, f *flujo, conn net.Conn) {
	buf := make([]byte, maxDatosEnvio)
	for {
		n, err := conn.Read(buf)
		if n > 0 {
			datos := append([]byte(nil), buf[:n]...)
			if !srv.encolarData(s, f, datos) {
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

// encolarData asigna seq y guarda la trama sin confirmar; la
// manda siguienteTrama en la proxima respuesta. Espera ventana
// libre para no leer del destino mas rapido de lo que el
// cliente confirma.
func (srv *servidor) encolarData(s *sesion, f *flujo, datos []byte) bool {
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
			f.sinAck[seq] = &tramaSinAck{datos: datos}
			f.sinAckBytes += len(datos)
			f.mu.Unlock()
			srv.ct.bytesBajada.Add(int64(len(datos)))
			return true
		}
		f.mu.Unlock()
		select {
		case <-f.despertar:
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// cerrarConClose encola CLOSE y deja el flujo como tumba un
// rato; la repeticion de control de siguienteTrama cubre la
// perdida de la respuesta.
func (srv *servidor) cerrarConClose(s *sesion, f *flujo) {
	f.mu.Lock()
	if f.tumba || f.cerrado {
		f.mu.Unlock()
		return
	}
	f.tumba = true
	f.cerrado = true
	f.tumbaHasta = time.Now().Add(30 * time.Second)
	conn := f.conn
	f.conn = nil
	f.mu.Unlock()
	f.senalar()
	if conn != nil {
		conn.Close()
	}
	s.encolarControl(tramaCLOSE, f.id, 0, nil)
}

func (srv *servidor) recibirData(s *sesion, streamID, seq uint32, datos []byte) {
	f := s.buscarFlujo(streamID)
	if f == nil {
		s.encolarControl(tramaCLOSE, streamID, 0, nil)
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
	ack := f.recvNext
	f.mu.Unlock()
	f.senalar()
	if desbordado {
		if srv.quitarFlujo(s, f) {
			s.encolarControl(tramaCLOSE, streamID, 0, nil)
		}
		return
	}
	s.encolarControl(tramaACK, streamID, ack, nil)
}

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

// procesarTrama aplica una trama de subida ya descifrada.
func (srv *servidor) procesarTrama(s *sesion, plano []byte) {
	if len(plano) < cabeceraTrama {
		return
	}
	tipo := plano[0]
	streamID := binary.BigEndian.Uint32(plano[1:5])
	seq := binary.BigEndian.Uint32(plano[5:9])
	carga := plano[cabeceraTrama:]
	switch tipo {
	case tramaPAD:
		// Polling sin subida.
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
		s.encolarControl(tramaPONG, 0, 0, carga)
	default:
		// OPEN_OK, OPEN_FAIL, PONG y desconocidos: ignorar.
	}
}

// reloj expira sesiones sin consultas (~180 s), retira tumbas
// vencidas y encola CLOSE de flujos con EOF ya confirmados.
func (srv *servidor) reloj() {
	reloj := time.NewTicker(5 * time.Second)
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
				f.mu.Lock()
				tumbaVencida := f.tumba && ahora.After(f.tumbaHasta)
				cerrar := f.destinoEOF && len(f.sinAck) == 0 &&
					!f.tumba && !f.cerrado
				f.mu.Unlock()
				if tumbaVencida {
					srv.quitarFlujo(s, f)
				} else if cerrar {
					srv.cerrarConClose(s, f)
				}
			}
		}
	}
}

// ---------------- DNS en el cable ----------------

type consulta struct {
	id        uint16
	rd        bool // recursion deseada, se copia a la respuesta
	etiquetas []string
	qtype     uint16
	qclass    uint16
	pregunta  []byte // seccion de pregunta tal cual, para eco
}

// analizarConsulta lee cabecera y primera pregunta. Sin
// compresion en el qname (las consultas no la usan).
func analizarConsulta(datos []byte) (*consulta, bool) {
	if len(datos) < 12 {
		return nil, false
	}
	flags := binary.BigEndian.Uint16(datos[2:4])
	if flags&0x8000 != 0 { // es respuesta, no consulta
		return nil, false
	}
	if (flags>>11)&0xF != 0 { // opcode distinto de QUERY
		return nil, false
	}
	if binary.BigEndian.Uint16(datos[4:6]) != 1 { // QDCOUNT
		return nil, false
	}
	c := &consulta{
		id: binary.BigEndian.Uint16(datos[0:2]),
		rd: flags&0x0100 != 0,
	}
	pos := 12
	for {
		if pos >= len(datos) {
			return nil, false
		}
		n := int(datos[pos])
		pos++
		if n == 0 {
			break
		}
		if n > 63 || pos+n > len(datos) {
			return nil, false
		}
		c.etiquetas = append(c.etiquetas, string(datos[pos:pos+n]))
		pos += n
	}
	if pos+4 > len(datos) {
		return nil, false
	}
	c.qtype = binary.BigEndian.Uint16(datos[pos : pos+2])
	c.qclass = binary.BigEndian.Uint16(datos[pos+2 : pos+4])
	c.pregunta = datos[12 : pos+4]
	return c, true
}

// respuesta arma el paquete DNS de respuesta. Si txt no es
// vacio va un registro TXT (TTL 0) con strings de hasta 255.
func (c *consulta) respuesta(rcode uint16, txt string) []byte {
	flags := uint16(0x8400) | rcode // QR + AA
	if c.rd {
		flags |= 0x0100 // RD copiado
	}
	flags |= 0x0080 // RA
	an := uint16(0)
	if txt != "" {
		an = 1
	}
	salida := make([]byte, 12)
	binary.BigEndian.PutUint16(salida[0:2], c.id)
	binary.BigEndian.PutUint16(salida[2:4], flags)
	binary.BigEndian.PutUint16(salida[4:6], 1)
	binary.BigEndian.PutUint16(salida[6:8], an)
	salida = append(salida, c.pregunta...)
	if txt == "" {
		return salida
	}
	var rdata []byte
	for len(txt) > 0 {
		n := 255
		if len(txt) < n {
			n = len(txt)
		}
		rdata = append(rdata, byte(n))
		rdata = append(rdata, txt[:n]...)
		txt = txt[n:]
	}
	salida = append(salida, 0xC0, 0x0C) // puntero al qname
	var tmp [10]byte
	binary.BigEndian.PutUint16(tmp[0:2], 16) // TXT
	binary.BigEndian.PutUint16(tmp[2:4], 1)  // IN
	binary.BigEndian.PutUint32(tmp[4:8], 0)  // TTL 0: sin cache
	binary.BigEndian.PutUint16(tmp[8:10], uint16(len(rdata)))
	salida = append(salida, tmp[:]...)
	return append(salida, rdata...)
}

// atenderConsulta procesa un datagrama DNS y devuelve la
// respuesta (nil = silencio ante basura no-DNS).
func (srv *servidor) atenderConsulta(addr *net.UDPAddr, datos []byte) []byte {
	c, ok := analizarConsulta(datos)
	if !ok {
		return nil
	}
	srv.ct.consultas.Add(1)
	etiquetasDominio := strings.Split(srv.cfg.domain, ".")
	if len(c.etiquetas) < len(etiquetasDominio) {
		srv.ct.rechazadas.Add(1)
		return c.respuesta(5, "") // REFUSED: fuera del dominio
	}
	sufijo := c.etiquetas[len(c.etiquetas)-len(etiquetasDominio):]
	for i, etiqueta := range etiquetasDominio {
		if !strings.EqualFold(sufijo[i], etiqueta) {
			srv.ct.rechazadas.Add(1)
			return c.respuesta(5, "") // REFUSED
		}
	}
	if c.qtype != 16 || c.qclass != 1 {
		return c.respuesta(0, "") // NODATA generico
	}
	carga := c.etiquetas[:len(c.etiquetas)-len(etiquetasDominio)]
	if len(carga) == 0 {
		return c.respuesta(3, "") // NXDOMAIN: sin carga
	}
	codificado := strings.ToUpper(strings.Join(carga, ""))
	crudo, err := base32SinPadding.DecodeString(codificado)
	if err != nil {
		srv.ct.rechazadas.Add(1)
		return c.respuesta(3, "") // NXDOMAIN generico
	}
	contrasena := leerContrasena(srv.cfg.passFile)
	if contrasena == "" {
		srv.ct.rechazadas.Add(1)
		return c.respuesta(3, "")
	}
	clave := claveDesdeContrasena(contrasena)
	gcm, err := nuevoGCM(clave[:])
	if err != nil {
		return c.respuesta(3, "")
	}
	sessionID, contador, plano, ok := descifrarTrama(gcm, crudo)
	if !ok || len(plano) < cabeceraTrama {
		srv.ct.rechazadas.Add(1)
		return c.respuesta(3, "") // no descifra: NXDOMAIN, sin filtrar
	}

	ahora := time.Now()
	srv.mu.Lock()
	s := srv.sesiones[sessionID]
	if s == nil {
		// Primer contacto: crear sesion si hay cupo.
		if len(srv.sesiones) >= srv.cfg.maxGlobal {
			srv.mu.Unlock()
			srv.ct.rechazadas.Add(1)
			return c.respuesta(3, "")
		}
		ip := addr.IP.String()
		enIP := 0
		for _, otra := range srv.sesiones {
			otra.mu.Lock()
			if otra.ipOrigen == ip {
				enIP++
			}
			otra.mu.Unlock()
		}
		if enIP >= srv.cfg.maxIP {
			srv.mu.Unlock()
			srv.ct.rechazadas.Add(1)
			return c.respuesta(3, "")
		}
		s = &sesion{
			id:          sessionID,
			srv:         srv,
			ipOrigen:    ip,
			ultimoVisto: ahora,
			gcm:         gcm,
			flujos:      make(map[uint32]*flujo),
		}
		srv.sesiones[sessionID] = s
		srv.ct.sesionesOK.Add(1)
	}
	srv.mu.Unlock()

	// Consulta repetida exacta (reintento del resolver): no se
	// reprocesa la trama, pero si se responde con la siguiente.
	hash := sha256.Sum256(crudo)
	s.mu.Lock()
	repetida := s.hayUltimo && s.ultimoCliente == contador && s.ultimoHash == hash
	s.mu.Unlock()
	if !repetida {
		if !s.contadorClienteValido(contador) {
			srv.ct.rechazadas.Add(1)
			return c.respuesta(3, "") // replay o contador reutilizado
		}
		s.mu.Lock()
		s.ultimoCliente, s.ultimoHash, s.hayUltimo = contador, hash, true
		s.mu.Unlock()
		srv.procesarTrama(s, plano)
	}
	s.mu.Lock()
	s.ultimoVisto = ahora
	s.ipOrigen = addr.IP.String()
	s.gcm = gcm // la contrasena pudo cambiar; responde con la actual
	s.contadorS++
	contadorServidor := s.contadorS
	if contadorServidor == 0 { // vuelta completa: expirar sesion
		s.mu.Unlock()
		srv.cerrarSesion(s)
		return c.respuesta(3, "")
	}
	s.mu.Unlock()

	trama := s.siguienteTrama(ahora)
	planoRespuesta := make([]byte, cabeceraTrama+len(trama.datos))
	planoRespuesta[0] = trama.tipo
	binary.BigEndian.PutUint32(planoRespuesta[1:5], trama.streamID)
	binary.BigEndian.PutUint32(planoRespuesta[5:9], trama.seq)
	copy(planoRespuesta[cabeceraTrama:], trama.datos)
	crudoRespuesta := cifrarTrama(gcm, sessionID, contadorServidor, planoRespuesta)
	txt := strings.ToLower(base32SinPadding.EncodeToString(crudoRespuesta))
	return c.respuesta(0, txt)
}

func main() {
	cfg := configDefecto()
	flag.IntVar(&cfg.port, "port", cfg.port, "puerto UDP publico XDNS (defecto 53)")
	flag.StringVar(&cfg.bind, "bind", cfg.bind, "direccion de escucha (vacio = todas)")
	flag.StringVar(&cfg.domain, "domain", cfg.domain, "dominio con registro NS hacia este servidor (obligatorio)")
	flag.StringVar(&cfg.passFile, "pass-file", cfg.passFile, "archivo de la contrasena")
	flag.IntVar(&cfg.maxGlobal, "max-global", cfg.maxGlobal, "limite global de sesiones")
	flag.IntVar(&cfg.maxIP, "max-ip", cfg.maxIP, "limite de sesiones por IP de origen (resolver)")
	flag.IntVar(&cfg.maxStreams, "max-streams", cfg.maxStreams, "flujos maximos por sesion")
	flag.IntVar(&cfg.maxStreamsGlob, "max-streams-global", cfg.maxStreamsGlob, "flujos maximos globales")
	flag.IntVar(&cfg.dialSegundos, "dial-timeout", cfg.dialSegundos, "segundos para conectar al destino")
	flag.Parse()
	cfg.domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(cfg.domain), "."))
	if cfg.port < 1 || cfg.port > 65535 || cfg.maxGlobal < 1 ||
		cfg.maxIP < 1 || cfg.maxStreams < 1 || cfg.passFile == "" ||
		!dominioValido(cfg.domain) {
		registrar("configuracion invalida (se exige --domain valido)")
		os.Exit(1)
	}

	srv := nuevoServidor(cfg)
	direccion, err := net.ResolveUDPAddr("udp",
		net.JoinHostPort(cfg.bind, strconv.Itoa(cfg.port)))
	if err != nil {
		registrar("direccion invalida: %v", err)
		os.Exit(1)
	}
	escucha, err := net.ListenUDP("udp", direccion)
	if err != nil {
		registrar("no se pudo escuchar en %d/udp: %v", cfg.port, err)
		os.Exit(1)
	}
	escucha.SetReadBuffer(1 << 20)
	go srv.reloj()
	go func() {
		reloj := time.NewTicker(time.Minute)
		defer reloj.Stop()
		for range reloj.C {
			srv.mu.Lock()
			activas := len(srv.sesiones)
			srv.mu.Unlock()
			registrar("conteos consultas=%d rechazadas=%d sesiones=%d activas=%d "+
				"flujos=%d flujos_ok=%d flujos_fallo=%d subida=%d bajada=%d",
				srv.ct.consultas.Load(), srv.ct.rechazadas.Load(),
				srv.ct.sesionesOK.Load(), activas,
				srv.flujosGlob.Load(), srv.ct.flujosOK.Load(),
				srv.ct.flujosFallo.Load(), srv.ct.bytesSubida.Load(),
				srv.ct.bytesBajada.Load())
		}
	}()
	registrar("%s escuchando en %s/udp (dominio %s)",
		nombreProtocolo, escucha.LocalAddr(), cfg.domain)
	buf := make([]byte, 65535)
	for {
		n, addr, err := escucha.ReadFromUDP(buf)
		if err != nil {
			continue
		}
		// En orden: cada consulta trae una trama y se lleva otra.
		if respuesta := srv.atenderConsulta(addr, buf[:n]); respuesta != nil {
			escucha.WriteToUDP(respuesta, addr)
		}
	}
}

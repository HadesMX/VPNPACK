// XTCP (Go, solo stdlib): tunel TCP crudo multiplexado,
// sin SNI, sin Host y sin payload. Solo contrasena. Escucha
// directo en los puertos publicos (defecto 8080 y 90), sin Nginx.
//
// Contrato con el cliente (no cambiar sin cambiar la app):
//   - Saludo cliente->servidor: 32 bytes de sal aleatoria +
//     32 bytes de prueba = HMAC-SHA256(clave=SHA256(contrasena
//     UTF-8), msg="vpnpack-tcp-v1-cliente" || sal_c). Sin texto
//     claro ni cabeceras.
//   - Si la prueba no coincide (comparacion en tiempo
//     constante), se cierra en silencio, sin respuesta.
//   - Si coincide, servidor->cliente: 32 bytes de sal aleatoria
//   - 32 bytes de prueba = HMAC-SHA256(clave=SHA256(contrasena),
//     msg="vpnpack-tcp-v1-servidor" || sal_c || sal_s).
//   - Claves de sesion con HKDF-SHA256: extract con
//     sal=sal_c||sal_s e IKM=contrasena UTF-8; expand con
//     info="vpnpack-tcp-v1-c2s" (32 bytes cliente->servidor) e
//     info="vpnpack-tcp-v1-s2c" (32 bytes servidor->cliente).
//   - Tramas cifradas AES-256-GCM: en el cable, 2 bytes BE con
//     la longitud del ciphertext (incluye el tag de 16 bytes) +
//     ciphertext. Nonce de 12 bytes: 4 bytes cero + contador
//     uint64 BE desde 0 por direccion (claves distintas).
//   - Texto plano de trama: tipo(1) + streamId uint32 BE +
//     dataLen uint16 BE + datos + relleno aleatorio. Maximo
//     16384 bytes de texto plano; al enviar, maximo 8192 bytes
//     de datos por trama.
//   - Tipos: 1 OPEN (datos: atyp 1=IPv4/3=dominio/4=IPv6,
//     direccion [dominio: 1 byte de longitud + bytes], puerto
//     uint16 BE), 2 DATA, 3 CLOSE, 4 OPEN_OK, 5 OPEN_FAIL,
//     6 PING, 7 PONG, 8 PAD (stream 0).
//   - La contrasena vive en un archivo del servidor (defecto
//     /etc/vpnpack/tcp.pass, permisos 600, fuera del repo) y se
//     lee en cada saludo, asi cambiarla surte efecto en las
//     conexiones nuevas sin reiniciar.
//   - Destinos privados/loopback/link-local rechazados salvo
//     --allow-private 1 (solo pruebas locales). Limites global,
//     por IP y de flujos. Saludo con timeout de 10 s.
//   - Registro sin secretos: solo conteos. Nunca contrasena,
//     IP ni destinos.
//
// Uso:
//
//	tcp --ports 8080,90 --pass-file /etc/vpnpack/tcp.pass \
//	    [--max-global 128] [--max-ip 16] [--max-streams 64] [--pad 1]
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
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Nombre visible del protocolo: cambiar aqui (y TCP_NOMBRE en el
// panel) renombra el protocolo. Las cadenas "vpnpack-tcp-v1-*"
// del contrato NO se cambian con el nombre: la app las espera tal
// cual.
const nombreProtocolo = "XTCP"

const (
	tramaOPEN     = 1
	tramaDATA     = 2
	tramaCLOSE    = 3
	tramaOPENOK   = 4
	tramaOPENFAIL = 5
	tramaPING     = 6
	tramaPONG     = 7
	tramaPAD      = 8

	cabeceraTrama    = 7 // tipo 1B + streamId 4B + dataLen 2B
	maxTextoPlano    = 16384
	maxDatosEnvio    = 8192
	tagGCM           = 16
	maxPendiente     = 1 << 20 // DATA en espera mientras conecta un flujo
	timeoutSaludo    = 10 * time.Second
	timeoutEscritura = 30 * time.Second
)

func registrar(formato string, args ...interface{}) {
	// Solo conteos y estado: nunca contrasena, IP ni destinos.
	fmt.Fprintf(os.Stderr, "%s %s\n",
		time.Now().Format("2006-01-02 15:04:05"),
		fmt.Sprintf(formato, args...))
}

type config struct {
	ports          string
	port           int // legado: --port, un solo puerto
	bind           string
	passFile       string
	maxGlobal      int // conexiones
	maxIP          int // conexiones por IP
	maxStreams     int // flujos por sesion
	maxStreamsGlob int
	dialSegundos   int
	pad            int
	allowPrivate   int
}

func configDefecto() *config {
	return &config{
		ports:          "8080,90",
		passFile:       "/etc/vpnpack/tcp.pass",
		maxGlobal:      128,
		maxIP:          16,
		maxStreams:     64,
		maxStreamsGlob: 1024,
		dialSegundos:   10,
		pad:            1,
	}
}

type contadores struct {
	conexiones  atomic.Int64
	rechazadas  atomic.Int64
	activas     atomic.Int64
	flujosOK    atomic.Int64
	flujosFallo atomic.Int64
	bytesSubida atomic.Int64
	bytesBajada atomic.Int64
}

// ---------------- Limites ----------------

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

func pruebaSaludo(clave [32]byte, etiqueta string, sales ...[]byte) []byte {
	mac := hmac.New(sha256.New, clave[:])
	mac.Write([]byte(etiqueta))
	for _, sal := range sales {
		mac.Write(sal)
	}
	return mac.Sum(nil)
}

// hkdfSHA256 es HKDF (RFC 5869) con SHA-256, a mano con stdlib:
// extract con la sal dada y expand con la info dada.
func hkdfSHA256(ikm, sal, info []byte, longitud int) []byte {
	extract := hmac.New(sha256.New, sal)
	extract.Write(ikm)
	prk := extract.Sum(nil)

	var salida, bloque []byte
	for contador := byte(1); len(salida) < longitud; contador++ {
		expand := hmac.New(sha256.New, prk)
		expand.Write(bloque)
		expand.Write(info)
		expand.Write([]byte{contador})
		bloque = expand.Sum(nil)
		salida = append(salida, bloque...)
	}
	return salida[:longitud]
}

func nonceContador(contador uint64) []byte {
	nonce := make([]byte, 12) // 4 bytes cero + contador uint64 BE
	binary.BigEndian.PutUint64(nonce[4:], contador)
	return nonce
}

func nuevoGCM(clave []byte) (cipher.AEAD, error) {
	bloque, err := aes.NewCipher(clave)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(bloque)
}

// ---------------- Sesion y flujos ----------------

type flujo struct {
	id          uint32
	mu          sync.Mutex // estado: conn, conectando, cerrado, pendiente
	muEscritura sync.Mutex
	conn        net.Conn
	conectando  bool
	cerrado     bool
	pendiente   [][]byte
	pendBytes   int
}

func (f *flujo) estaCerrado() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cerrado
}

func cerrarFlujo(f *flujo) {
	f.mu.Lock()
	f.cerrado = true
	f.conectando = false
	f.pendiente = nil
	f.pendBytes = 0
	conn := f.conn
	f.conn = nil
	f.mu.Unlock()
	if conn != nil {
		conn.Close()
	}
}

type sesion struct {
	conn net.Conn
	srv  *servidor

	mu     sync.Mutex
	flujos map[uint32]*flujo

	muEscritura sync.Mutex
	gcmS2C      cipher.AEAD
	contadorS2C uint64
	gcmC2S      cipher.AEAD
	contadorC2S uint64 // solo lo toca el lector de la sesion
}

func (s *sesion) buscarFlujo(id uint32) *flujo {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.flujos[id]
}

// enviar cifra y manda una trama. Los datos no pasan de
// maxDatosEnvio (los llamadores trocean o recortan). El relleno
// aleatorio va tras los datos, dentro del texto plano.
func (s *sesion) enviar(tipo byte, streamID uint32, datos []byte) bool {
	if len(datos) > maxDatosEnvio {
		datos = datos[:maxDatosEnvio]
	}
	relleno := 0
	if s.srv.cfg.pad != 0 {
		n := make([]byte, 1)
		if _, err := rand.Read(n); err == nil {
			relleno = 16 + int(n[0])%240
		}
	}
	plano := make([]byte, cabeceraTrama+len(datos)+relleno)
	plano[0] = tipo
	binary.BigEndian.PutUint32(plano[1:5], streamID)
	binary.BigEndian.PutUint16(plano[5:7], uint16(len(datos)))
	copy(plano[cabeceraTrama:], datos)
	if relleno > 0 {
		rand.Read(plano[cabeceraTrama+len(datos):])
	}

	s.muEscritura.Lock()
	defer s.muEscritura.Unlock()
	cifrado := s.gcmS2C.Seal(nil, nonceContador(s.contadorS2C), plano, nil)
	s.contadorS2C++
	cable := make([]byte, 2+len(cifrado))
	binary.BigEndian.PutUint16(cable[:2], uint16(len(cifrado)))
	copy(cable[2:], cifrado)
	s.conn.SetWriteDeadline(time.Now().Add(timeoutEscritura))
	_, err := s.conn.Write(cable)
	s.conn.SetWriteDeadline(time.Time{})
	if err != nil {
		s.conn.Close() // despierta al lector y cierra la sesion
		return false
	}
	s.srv.ct.bytesBajada.Add(int64(len(datos)))
	return true
}

// recibir lee y descifra la siguiente trama. Devuelve tipo,
// streamId y datos (sin el relleno). Cualquier error cierra la
// sesion: no se responde nada a tramas invalidas.
func (s *sesion) recibir() (byte, uint32, []byte, error) {
	var cab [2]byte
	if _, err := io.ReadFull(s.conn, cab[:]); err != nil {
		return 0, 0, nil, err
	}
	longitud := int(binary.BigEndian.Uint16(cab[:]))
	if longitud < cabeceraTrama+tagGCM ||
		longitud > maxTextoPlano+tagGCM {
		return 0, 0, nil, fmt.Errorf("longitud de trama invalida")
	}
	cifrado := make([]byte, longitud)
	if _, err := io.ReadFull(s.conn, cifrado); err != nil {
		return 0, 0, nil, err
	}
	plano, err := s.gcmC2S.Open(nil, nonceContador(s.contadorC2S), cifrado, nil)
	if err != nil {
		return 0, 0, nil, err
	}
	s.contadorC2S++
	if len(plano) < cabeceraTrama {
		return 0, 0, nil, fmt.Errorf("trama corta")
	}
	tipo := plano[0]
	streamID := binary.BigEndian.Uint32(plano[1:5])
	dataLen := int(binary.BigEndian.Uint16(plano[5:7]))
	if cabeceraTrama+dataLen > len(plano) {
		return 0, 0, nil, fmt.Errorf("dataLen invalido")
	}
	datos := plano[cabeceraTrama : cabeceraTrama+dataLen]
	s.srv.ct.bytesSubida.Add(int64(dataLen))
	return tipo, streamID, datos, nil
}

// cerrarFlujos retira y cierra todos los flujos de la sesion.
func (s *sesion) cerrarFlujos() {
	s.mu.Lock()
	flujos := make([]*flujo, 0, len(s.flujos))
	for _, f := range s.flujos {
		flujos = append(flujos, f)
	}
	s.flujos = make(map[uint32]*flujo)
	s.mu.Unlock()
	s.srv.flujosGlobales.Add(-int64(len(flujos)))
	for _, f := range flujos {
		cerrarFlujo(f)
	}
}

// ---------------- Servidor ----------------

type servidor struct {
	cfg *config
	ct  contadores
	lim *limites

	flujosGlobales atomic.Int64
}

// quitarFlujo retira el flujo de la sesion (una sola vez) y lo
// cierra. Devuelve true si era el flujo registrado.
func (srv *servidor) quitarFlujo(s *sesion, f *flujo) bool {
	s.mu.Lock()
	actual, ok := s.flujos[f.id]
	if !ok || actual != f {
		s.mu.Unlock()
		return false
	}
	delete(s.flujos, f.id)
	s.mu.Unlock()
	srv.flujosGlobales.Add(-1)
	cerrarFlujo(f)
	return true
}

// atender hace el saludo y, si la contrasena coincide, releva
// tramas hasta que el cliente cierra o algo falla. Con
// contrasena mala se cierra en silencio, sin respuesta.
func (srv *servidor) atender(cliente net.Conn) {
	srv.ct.conexiones.Add(1)
	ip, _, _ := net.SplitHostPort(cliente.RemoteAddr().String())
	if !srv.lim.tomarIP(ip) {
		srv.ct.rechazadas.Add(1)
		cliente.Close()
		return
	}
	defer srv.lim.soltarIP(ip)
	defer cliente.Close()

	// Saludo: 32 bytes de sal + 32 bytes de prueba, con timeout.
	cliente.SetDeadline(time.Now().Add(timeoutSaludo))
	saludo := make([]byte, 64)
	if _, err := io.ReadFull(cliente, saludo); err != nil {
		srv.ct.rechazadas.Add(1)
		return
	}
	salC, pruebaC := saludo[:32], saludo[32:]
	contrasena := leerContrasena(srv.cfg.passFile)
	clave := sha256.Sum256([]byte(contrasena))
	esperada := pruebaSaludo(clave, "vpnpack-tcp-v1-cliente", salC)
	if contrasena == "" || !hmac.Equal(pruebaC, esperada) {
		srv.ct.rechazadas.Add(1)
		return // cierre en silencio, sin respuesta
	}

	salS := make([]byte, 32)
	if _, err := rand.Read(salS); err != nil {
		return
	}
	respuesta := append(append([]byte(nil), salS...),
		pruebaSaludo(clave, "vpnpack-tcp-v1-servidor", salC, salS)...)
	if _, err := cliente.Write(respuesta); err != nil {
		return
	}
	cliente.SetDeadline(time.Time{})
	if tc, ok := cliente.(*net.TCPConn); ok {
		tc.SetKeepAlive(true)
		tc.SetKeepAlivePeriod(time.Minute)
		tc.SetNoDelay(true)
	}

	salHKDF := append(append([]byte(nil), salC...), salS...)
	claveC2S := hkdfSHA256([]byte(contrasena), salHKDF,
		[]byte("vpnpack-tcp-v1-c2s"), 32)
	claveS2C := hkdfSHA256([]byte(contrasena), salHKDF,
		[]byte("vpnpack-tcp-v1-s2c"), 32)
	gcmC2S, err := nuevoGCM(claveC2S)
	if err != nil {
		return
	}
	gcmS2C, err := nuevoGCM(claveS2C)
	if err != nil {
		return
	}

	s := &sesion{
		conn:   cliente,
		srv:    srv,
		flujos: make(map[uint32]*flujo),
		gcmC2S: gcmC2S,
		gcmS2C: gcmS2C,
	}
	srv.ct.activas.Add(1)
	defer srv.ct.activas.Add(-1)
	defer s.cerrarFlujos()

	for {
		tipo, streamID, datos, err := s.recibir()
		if err != nil {
			return
		}
		switch tipo {
		case tramaPAD:
			// Ignorar.
		case tramaOPEN:
			srv.abrirFlujo(s, streamID, datos)
		case tramaDATA:
			srv.escribirFlujo(s, streamID, datos)
		case tramaCLOSE:
			if f := s.buscarFlujo(streamID); f != nil {
				srv.quitarFlujo(s, f)
			}
		case tramaPING:
			copia := append([]byte(nil), datos...)
			s.enviar(tramaPONG, streamID, copia)
		default:
			// PONG, OPEN_OK, OPEN_FAIL y desconocidos: ignorar.
		}
	}
}

// analizarDestino lee los datos de OPEN: atyp + direccion +
// puerto 2B BE. Devuelve host (IP o dominio) y puerto.
func analizarDestino(datos []byte) (string, int, bool) {
	if len(datos) < 1 {
		return "", 0, false
	}
	var host string
	resto := datos[1:]
	switch datos[0] {
	case 1: // IPv4
		if len(resto) < 4 {
			return "", 0, false
		}
		host = net.IP(resto[:4]).String()
		resto = resto[4:]
	case 4: // IPv6
		if len(resto) < 16 {
			return "", 0, false
		}
		host = net.IP(resto[:16]).String()
		resto = resto[16:]
	case 3: // dominio
		if len(resto) < 1 {
			return "", 0, false
		}
		n := int(resto[0])
		if n == 0 || len(resto) < 1+n {
			return "", 0, false
		}
		host = string(resto[1 : 1+n])
		if !dominioValido(host) {
			return "", 0, false
		}
		resto = resto[1+n:]
	default:
		return "", 0, false
	}
	if len(resto) != 2 {
		return "", 0, false
	}
	puerto := int(binary.BigEndian.Uint16(resto))
	if puerto == 0 {
		return "", 0, false
	}
	return host, puerto, true
}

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
	permitirPrivadas := srv.cfg.allowPrivate != 0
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
		if !ipPermitida(ip, permitirPrivadas) {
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
	host, puerto, ok := analizarDestino(datos)
	if !ok || streamID == 0 {
		srv.ct.flujosFallo.Add(1)
		s.enviar(tramaOPENFAIL, streamID, nil)
		return
	}
	s.mu.Lock()
	if _, existe := s.flujos[streamID]; existe ||
		len(s.flujos) >= srv.cfg.maxStreams {
		s.mu.Unlock()
		srv.ct.flujosFallo.Add(1)
		s.enviar(tramaOPENFAIL, streamID, nil)
		return
	}
	if srv.flujosGlobales.Add(1) > int64(srv.cfg.maxStreamsGlob) {
		srv.flujosGlobales.Add(-1)
		s.mu.Unlock()
		srv.ct.flujosFallo.Add(1)
		s.enviar(tramaOPENFAIL, streamID, nil)
		return
	}
	f := &flujo{id: streamID, conectando: true}
	s.flujos[streamID] = f
	s.mu.Unlock()

	go func() {
		conn, err := srv.conectarDestino(host, puerto)
		if err != nil {
			srv.ct.flujosFallo.Add(1)
			if srv.quitarFlujo(s, f) {
				s.enviar(tramaOPENFAIL, streamID, nil)
			}
			return
		}
		// Volcar el DATA que llego mientras conectaba, en orden,
		// antes de dar el flujo por abierto. muEscritura impide
		// que un DATA nuevo se cuele por delante.
		f.muEscritura.Lock()
		f.mu.Lock()
		if f.cerrado {
			f.mu.Unlock()
			f.muEscritura.Unlock()
			conn.Close()
			return
		}
		f.conn = conn
		f.mu.Unlock()
		srv.ct.flujosOK.Add(1)
		s.enviar(tramaOPENOK, streamID, nil)
		for {
			f.mu.Lock()
			pendiente := f.pendiente
			f.pendiente = nil
			f.pendBytes = 0
			if len(pendiente) == 0 {
				f.conectando = false
				f.mu.Unlock()
				break
			}
			f.mu.Unlock()
			for _, trozo := range pendiente {
				if !escribirConn(conn, trozo) {
					f.muEscritura.Unlock()
					if srv.quitarFlujo(s, f) {
						s.enviar(tramaCLOSE, streamID, nil)
					}
					return
				}
			}
		}
		f.muEscritura.Unlock()
		srv.leerFlujo(s, f, conn)
	}()
}

func escribirConn(conn net.Conn, datos []byte) bool {
	conn.SetWriteDeadline(time.Now().Add(timeoutEscritura))
	_, err := conn.Write(datos)
	conn.SetWriteDeadline(time.Time{})
	return err == nil
}

func (srv *servidor) escribirFlujo(s *sesion, streamID uint32, datos []byte) {
	f := s.buscarFlujo(streamID)
	if f == nil {
		s.enviar(tramaCLOSE, streamID, nil)
		return
	}
	if len(datos) == 0 {
		return
	}
	f.muEscritura.Lock()
	f.mu.Lock()
	if f.cerrado {
		f.mu.Unlock()
		f.muEscritura.Unlock()
		return
	}
	if f.conectando {
		if f.pendBytes+len(datos) > maxPendiente {
			f.mu.Unlock()
			f.muEscritura.Unlock()
			if srv.quitarFlujo(s, f) {
				s.enviar(tramaCLOSE, streamID, nil)
			}
			return
		}
		f.pendiente = append(f.pendiente, append([]byte(nil), datos...))
		f.pendBytes += len(datos)
		f.mu.Unlock()
		f.muEscritura.Unlock()
		return
	}
	conn := f.conn
	f.mu.Unlock()
	ok := conn != nil && escribirConn(conn, datos)
	f.muEscritura.Unlock()
	if !ok && srv.quitarFlujo(s, f) {
		s.enviar(tramaCLOSE, streamID, nil)
	}
}

// leerFlujo pasa la bajada del destino a la sesion en tramas
// DATA de maximo maxDatosEnvio; al terminar (EOF o error) avisa
// CLOSE una vez.
func (srv *servidor) leerFlujo(s *sesion, f *flujo, conn net.Conn) {
	buf := make([]byte, maxDatosEnvio)
	for {
		n, err := conn.Read(buf)
		if n > 0 {
			if !s.enviar(tramaDATA, f.id, buf[:n]) {
				return
			}
			if f.estaCerrado() {
				return
			}
		}
		if err != nil {
			if srv.quitarFlujo(s, f) {
				s.enviar(tramaCLOSE, f.id, nil)
			}
			return
		}
	}
}

func parsePuertos(cfg *config) ([]int, bool) {
	texto := cfg.ports
	if cfg.port != 0 {
		texto = strconv.Itoa(cfg.port)
	}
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
	flag.StringVar(&cfg.ports, "ports", cfg.ports, "puertos publicos XTCP directos, separados por coma")
	flag.IntVar(&cfg.port, "port", 0, "legado: un solo puerto publico XTCP")
	flag.StringVar(&cfg.bind, "bind", cfg.bind, "direccion de escucha (vacio = todas)")
	flag.StringVar(&cfg.passFile, "pass-file", cfg.passFile, "archivo de la contrasena")
	flag.IntVar(&cfg.maxGlobal, "max-global", cfg.maxGlobal, "limite global de conexiones")
	flag.IntVar(&cfg.maxIP, "max-ip", cfg.maxIP, "limite de conexiones por IP")
	flag.IntVar(&cfg.maxStreams, "max-streams", cfg.maxStreams, "flujos maximos por sesion")
	flag.IntVar(&cfg.maxStreamsGlob, "max-streams-global", cfg.maxStreamsGlob, "flujos maximos globales")
	flag.IntVar(&cfg.dialSegundos, "dial-timeout", cfg.dialSegundos, "segundos para conectar al destino")
	flag.IntVar(&cfg.pad, "pad", cfg.pad, "1 = relleno aleatorio en cada trama")
	flag.IntVar(&cfg.allowPrivate, "allow-private", 0, "1 = permitir destinos privados/loopback (solo pruebas)")
	flag.Parse()
	puertos, okPuertos := parsePuertos(cfg)
	if !okPuertos || cfg.maxGlobal < 1 ||
		cfg.maxIP < 1 || cfg.maxStreams < 1 || cfg.passFile == "" {
		registrar("configuracion invalida")
		os.Exit(1)
	}

	srv := &servidor{cfg: cfg, lim: nuevosLimites(cfg.maxGlobal, cfg.maxIP)}
	var escuchas []net.Listener
	for _, puerto := range puertos {
		escucha, err := net.Listen("tcp",
			net.JoinHostPort(cfg.bind, strconv.Itoa(puerto)))
		if err != nil {
			registrar("no se pudo escuchar en %d: %v", puerto, err)
			for _, e := range escuchas { e.Close() }
			os.Exit(1)
		}
		escuchas = append(escuchas, escucha)
	}
	// Conteos cada minuto; sin contrasena, IP ni destinos.
	go func() {
		reloj := time.NewTicker(time.Minute)
		defer reloj.Stop()
		for range reloj.C {
			registrar("conteos conexiones=%d rechazadas=%d activas=%d "+
				"flujos=%d flujos_ok=%d flujos_fallo=%d subida=%d bajada=%d",
				srv.ct.conexiones.Load(), srv.ct.rechazadas.Load(),
				srv.ct.activas.Load(), srv.flujosGlobales.Load(),
				srv.ct.flujosOK.Load(), srv.ct.flujosFallo.Load(),
				srv.ct.bytesSubida.Load(), srv.ct.bytesBajada.Load())
		}
	}()
	for _, escucha := range escuchas {
		registrar("%s escuchando en %s", nombreProtocolo, escucha.Addr())
		go func(escucha net.Listener) {
			for {
				cliente, err := escucha.Accept()
				if err != nil { continue }
				if !srv.lim.tomarGlobal() {
					srv.ct.rechazadas.Add(1)
					cliente.Close()
					continue
				}
				go func(c net.Conn) {
					defer srv.lim.soltarGlobal()
					srv.atender(c)
				}(cliente)
			}
		}(escucha)
	}
	select {}
}

// XH2 propio (Go, solo stdlib): tunel TCP multiplexado en UN
// solo stream HTTP/2 bidireccional, pensado para ir tras Nginx
// (misma puerta 443 que SSL/V2Ray/WebSocket/MEEKTLS, separado
// por ruta; en el 80 sin TLS entra donde el sitio en claro ya
// existe, porque Nginx traduce a HTTP/2 hacia este servidor).
//
// Contrato con el cliente:
//   - Un POST HTTP/2 a la ruta propia (defecto /xh2). Cabeceras:
//     X-VPNPACK-Token (token secreto), Content-Type y Accept
//     video/mp2t (parece un streaming de video), User-Agent
//     libre. SNI y Host libres: este servidor los ignora y el
//     sitio Nginx que lo sirve acepta cualquiera (ver panel).
//   - El token vive en un archivo del servidor (defecto
//     /etc/vpnpack/h2.token, permisos 600) y se lee en cada
//     peticion (al abrir el stream), asi rotarlo surte efecto
//     en las conexiones nuevas sin reiniciar; el panel reinicia
//     el servicio al rotar para cortar las ya abiertas.
//     Comparacion en tiempo constante. Sin token, token malo,
//     ruta distinta, metodo distinto o HTTP/1.1: 404 generico,
//     igual que una ruta que no existe.
//   - Cuerpo en AMBOS sentidos = tramas binarias: tipo 1B,
//     streamID 4B big-endian, longitud 2B big-endian y payload.
//     Tipos: 0 PAD (se ignora), 1 OPEN (payload: tipoDir 1B
//     [1=IPv4 4B, 3=dominio len 1B + bytes, 4=IPv6 16B] +
//     puerto 2B BE), 2 DATA, 3 CLOSE, 4 OPEN_OK
//     (servidor->cliente, sin payload), 5 OPEN_FAIL, 6 PING,
//     7 PONG (mismo streamID y payload que el PING).
//   - Respuesta 200 video/mp2t continua, sin Content-Length:
//     las cabeceras salen al instante (flush) y cada trama de
//     bajada se escribe y se hace flush por separado, para que
//     el cliente reciba OPEN_OK/PONG/DATA sin esperar a que el
//     stream se cierre. Cerrar la subida (fin del cuerpo) o
//     desconectar cierra la sesion y todos sus flujos.
//   - Escucha SOLO en 127.0.0.1 (defecto puerto 10005); la
//     puerta publica es Nginx. Como no se usa x/net, este
//     servidor escucha en TLS con un certificado autofirmado
//     generado al arrancar: net/http activa HTTP/2 (ALPN h2)
//     solo sobre TLS. Nginx deriva la ruta con
//     grpc_pass grpcs://127.0.0.1:10005 y grpc_ssl_verify off
//     (el certificado interno no es de ningun dominio y no se
//     verifica; solo escucha en local) y pasa token, X-Real-IP
//     y Host con grpc_set_header. Como solo se escucha en
//     local, nadie mas puede inyectar X-Real-IP.
//   - Limites de conexiones global/por IP (X-Real-IP) y de
//     flujos por conexion y globales; al pasarlos, 404
//     generico (OPEN de mas: OPEN_FAIL).
//   - Los destinos privados/loopback se rechazan (el tunel es
//     para salir a Internet, no para tocar la red interna del
//     VPS) salvo --allow-private 1, pensado para pruebas
//     locales.
//   - Registro sin secretos: solo conteos. Nunca token, IP,
//     SNI, Host ni destinos.
//
// Uso:
//
//	h2 --port 10005 --route /xh2 \
//	   --token-file /etc/vpnpack/h2.token \
//	   [--max-global 128] [--max-ip 16] [--max-streams 64]
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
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
	tramaPAD      = 0
	tramaOPEN     = 1
	tramaDATA     = 2
	tramaCLOSE    = 3
	tramaOPENOK   = 4
	tramaOPENFAIL = 5
	tramaPING     = 6
	tramaPONG     = 7

	cabeceraTrama = 7 // tipo 1B + streamID 4B + longitud 2B
	trozoBajada   = 16384
	maxPendiente  = 1 << 20 // DATA en espera mientras conecta un flujo
	colaSalida    = 128     // tramas de bajada encoladas por conexion
)

func registrar(formato string, args ...interface{}) {
	// Solo conteos y estado: nunca token, IP ni destinos.
	fmt.Fprintf(os.Stderr, "%s %s\n",
		time.Now().Format("2006-01-02 15:04:05"),
		fmt.Sprintf(formato, args...))
}

type config struct {
	port           int
	route          string
	tokenFile      string
	maxGlobal      int // conexiones (streams HTTP/2)
	maxIP          int // conexiones por IP
	maxStreams     int // flujos por conexion
	maxStreamsGlob int
	dialSegundos   int
	allowPrivate   int
}

func configDefecto() *config {
	return &config{
		port:           10005,
		route:          "/xh2",
		tokenFile:      "/etc/vpnpack/h2.token",
		maxGlobal:      128,
		maxIP:          16,
		maxStreams:     64,
		maxStreamsGlob: 1024,
		dialSegundos:   10,
	}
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

func hacerTrama(tipo byte, streamID uint32, payload []byte) []byte {
	trama := make([]byte, cabeceraTrama+len(payload))
	trama[0] = tipo
	binary.BigEndian.PutUint32(trama[1:5], streamID)
	binary.BigEndian.PutUint16(trama[5:7], uint16(len(payload)))
	copy(trama[cabeceraTrama:], payload)
	return trama
}

// ---------------- Conexion y flujos ----------------

type flujo struct {
	id          uint32
	mu          sync.Mutex // estado: conn, conectando, cerrado, pendiente
	muEscritura sync.Mutex
	conn        net.Conn
	conectando  bool
	cerrado     bool
	hecho       chan struct{} // se cierra al cerrar el flujo
	pendiente   [][]byte
	pendBytes   int
}

func (f *flujo) estaCerrado() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cerrado
}

// conexion es un stream HTTP/2: la sesion entera del cliente.
type conexion struct {
	srv *servidor
	ip  string

	mu     sync.Mutex
	flujos map[uint32]*flujo

	salida    chan []byte
	hecho     chan struct{}
	cerrarUna sync.Once
}

func nuevaConexion(srv *servidor, ip string) *conexion {
	return &conexion{
		srv:    srv,
		ip:     ip,
		flujos: make(map[uint32]*flujo),
		salida: make(chan []byte, colaSalida),
		hecho:  make(chan struct{}),
	}
}

// encolar mete una trama de bajada; bloquea si la cola esta
// llena (contrapresion hacia el destino o hacia el lector de
// subida) hasta que el escritor la drene o la conexion se
// cierre. Si f no es nil, tambien despierta si ese flujo se
// cierra. Devuelve false si la trama ya no se puede entregar.
func (c *conexion) encolar(trama []byte, f *flujo) bool {
	if f != nil {
		select {
		case c.salida <- trama:
			return true
		case <-c.hecho:
			return false
		case <-f.hecho:
			return false
		}
	}
	select {
	case c.salida <- trama:
		return true
	case <-c.hecho:
		return false
	}
}

func (c *conexion) encolarControl(tipo byte, streamID uint32, payload []byte) {
	c.encolar(hacerTrama(tipo, streamID, payload), nil)
}

// cerrar termina la conexion y todos sus flujos (una vez).
func (c *conexion) cerrar() {
	c.cerrarUna.Do(func() {
		close(c.hecho)
		c.mu.Lock()
		flujos := make([]*flujo, 0, len(c.flujos))
		for _, f := range c.flujos {
			flujos = append(flujos, f)
		}
		c.flujos = make(map[uint32]*flujo)
		c.mu.Unlock()
		// Los flujos que aun estaban registrados cuentan aqui;
		// quitarFlujo solo descuenta los que retira el.
		c.srv.flujosGlobales.Add(-int64(len(flujos)))
		for _, f := range flujos {
			cerrarFlujo(f)
		}
	})
}

func cerrarFlujo(f *flujo) {
	f.mu.Lock()
	yaCerrado := f.cerrado
	f.cerrado = true
	f.conectando = false
	f.pendiente = nil
	f.pendBytes = 0
	conn := f.conn
	f.conn = nil
	f.mu.Unlock()
	if !yaCerrado {
		close(f.hecho)
	}
	if conn != nil {
		conn.Close()
	}
}

func (c *conexion) buscarFlujo(id uint32) *flujo {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.flujos[id]
}

// ---------------- Servidor ----------------

type servidor struct {
	cfg *config
	ct  contadores

	mu         sync.Mutex
	conexiones map[*conexion]struct{}
	porIP      map[string]int

	flujosGlobales atomic.Int64
}

func nuevoServidor(cfg *config) *servidor {
	return &servidor{
		cfg:        cfg,
		conexiones: make(map[*conexion]struct{}),
		porIP:      make(map[string]int),
	}
}

// cerrar corta todas las conexiones vivas (apagado y pruebas).
func (srv *servidor) cerrar() {
	srv.mu.Lock()
	conexiones := make([]*conexion, 0, len(srv.conexiones))
	for c := range srv.conexiones {
		conexiones = append(conexiones, c)
	}
	srv.mu.Unlock()
	for _, c := range conexiones {
		c.cerrar()
	}
}

func (srv *servidor) registrarConexion(c *conexion) bool {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if len(srv.conexiones) >= srv.cfg.maxGlobal ||
		srv.porIP[c.ip] >= srv.cfg.maxIP {
		return false
	}
	srv.conexiones[c] = struct{}{}
	srv.porIP[c.ip]++
	srv.ct.conexiones.Add(1)
	return true
}

func (srv *servidor) quitarConexion(c *conexion) {
	srv.mu.Lock()
	if _, ok := srv.conexiones[c]; ok {
		delete(srv.conexiones, c)
		if srv.porIP[c.ip] <= 1 {
			delete(srv.porIP, c.ip)
		} else {
			srv.porIP[c.ip]--
		}
	}
	srv.mu.Unlock()
	c.cerrar()
}

// quitarFlujo retira el flujo de la conexion (una sola vez) y
// lo cierra. Devuelve true si era el flujo registrado.
func (srv *servidor) quitarFlujo(c *conexion, f *flujo) bool {
	c.mu.Lock()
	actual, ok := c.flujos[f.id]
	if !ok || actual != f {
		c.mu.Unlock()
		return false
	}
	delete(c.flujos, f.id)
	c.mu.Unlock()
	srv.flujosGlobales.Add(-1)
	cerrarFlujo(f)
	return true
}

func leerToken(ruta string) string {
	datos, err := os.ReadFile(ruta)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(datos))
}

func ipReal(r *http.Request) string {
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

func noEncontrado(w http.ResponseWriter) {
	// Generico, como una ruta que no existe en Nginx.
	w.Header().Set("Server", "nginx")
	w.Header().Set("Content-Type", "text/html")
	w.WriteHeader(http.StatusNotFound)
	io.WriteString(w, "<html>\r\n<head><title>404 Not Found</title></head>\r\n"+
		"<body>\r\n<center><h1>404 Not Found</h1></center>\r\n"+
		"<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n")
}

func (srv *servidor) atender(w http.ResponseWriter, r *http.Request) {
	srv.ct.peticiones.Add(1)
	rechazar := func() {
		srv.ct.rechazadas.Add(1)
		noEncontrado(w)
	}
	// Solo el stream HTTP/2 del contrato: POST a la ruta con el
	// token. El Content-Type no se exige aqui (el cliente manda
	// video/mp2t y Nginx lo pasa con grpc_set_header, pero si
	// un Nginx lo reescribiera a application/grpc el tunel debe
	// seguir funcionando igual).
	tokenEsperado := leerToken(srv.cfg.tokenFile)
	tokenRecibido := r.Header.Get("X-VPNPACK-Token")
	if r.Method != http.MethodPost || r.URL.Path != srv.cfg.route ||
		r.ProtoMajor != 2 ||
		tokenEsperado == "" ||
		!hmac.Equal([]byte(tokenRecibido), []byte(tokenEsperado)) {
		rechazar()
		return
	}
	c := nuevaConexion(srv, ipReal(r))
	if !srv.registrarConexion(c) {
		rechazar()
		return
	}
	defer srv.quitarConexion(c)

	// Duplex completo: leer la subida mientras se escribe la
	// bajada en el mismo stream.
	http.NewResponseController(w).EnableFullDuplex()

	// Cabeceras ya, con flush: el cliente espera el 200 para
	// empezar a leer tramas (OPEN_OK, PONG, DATA).
	w.Header().Set("Server", "nginx")
	w.Header().Set("Content-Type", "video/mp2t")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	// Trama PAD inmediata: tras Nginx grpc_pass las cabeceras
	// de respuesta pueden quedar retenidas hasta el primer
	// DATA del upstream, y el cliente espera el :status antes
	// de mandar su PING: sin este DATA inicial ambos lados se
	// esperan (visto en VPS real: peticiones subian, flujos y
	// bytes a cero, app en "el servidor no respondio"). El
	// cliente ignora PAD.
	c.encolarControl(tramaPAD, 0, nil)

	// Si el cliente se va, cortar la sesion aunque el lector de
	// subida este bloqueado en otra cosa.
	go func() {
		<-r.Context().Done()
		c.cerrar()
	}()
	go srv.leerSubida(c, r.Body)

	// Escritor de bajada: una trama por escritura, flush en
	// cada una, hasta que la conexion se cierre.
	for {
		select {
		case trama := <-c.salida:
			if _, err := w.Write(trama); err != nil {
				return
			}
			srv.ct.bytesBajada.Add(int64(len(trama)))
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
		case <-c.hecho:
			return
		}
	}
}

// leerSubida aplica las tramas de subida del stream hasta que
// el cuerpo se acaba o se corta; entonces cierra la sesion.
// Una trama truncada corta el resto (ya autenticado; no se
// revela nada) y los tipos desconocidos se saltan.
func (srv *servidor) leerSubida(c *conexion, cuerpo io.Reader) {
	defer c.cerrar()
	cabecera := make([]byte, cabeceraTrama)
	for {
		if _, err := io.ReadFull(cuerpo, cabecera); err != nil {
			return
		}
		tipo := cabecera[0]
		streamID := binary.BigEndian.Uint32(cabecera[1:5])
		longitud := int(binary.BigEndian.Uint16(cabecera[5:7]))
		payload := make([]byte, longitud)
		if longitud > 0 {
			if _, err := io.ReadFull(cuerpo, payload); err != nil {
				return
			}
		}
		srv.ct.bytesSubida.Add(int64(cabeceraTrama + longitud))
		switch tipo {
		case tramaPAD:
			// Ignorar.
		case tramaOPEN:
			srv.abrirFlujo(c, streamID, payload)
		case tramaDATA:
			srv.escribirFlujo(c, streamID, payload)
		case tramaCLOSE:
			if f := c.buscarFlujo(streamID); f != nil {
				srv.quitarFlujo(c, f)
			}
		case tramaPING:
			c.encolarControl(tramaPONG, streamID, payload)
		default:
			// PONG, OPEN_OK, OPEN_FAIL y desconocidos: ignorar.
		}
	}
}

// analizarDestino lee el payload de OPEN: tipoDir + direccion +
// puerto 2B BE. Devuelve host (IP o dominio) y puerto.
func analizarDestino(payload []byte) (string, int, bool) {
	if len(payload) < 1 {
		return "", 0, false
	}
	var host string
	resto := payload[1:]
	switch payload[0] {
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

func (srv *servidor) abrirFlujo(c *conexion, streamID uint32, payload []byte) {
	host, puerto, ok := analizarDestino(payload)
	if !ok {
		srv.ct.flujosFallo.Add(1)
		c.encolarControl(tramaOPENFAIL, streamID, nil)
		return
	}
	c.mu.Lock()
	if _, existe := c.flujos[streamID]; existe ||
		len(c.flujos) >= srv.cfg.maxStreams {
		c.mu.Unlock()
		srv.ct.flujosFallo.Add(1)
		c.encolarControl(tramaOPENFAIL, streamID, nil)
		return
	}
	select {
	case <-c.hecho:
		c.mu.Unlock()
		return
	default:
	}
	if srv.flujosGlobales.Add(1) > int64(srv.cfg.maxStreamsGlob) {
		srv.flujosGlobales.Add(-1)
		c.mu.Unlock()
		srv.ct.flujosFallo.Add(1)
		c.encolarControl(tramaOPENFAIL, streamID, nil)
		return
	}
	f := &flujo{id: streamID, conectando: true, hecho: make(chan struct{})}
	c.flujos[streamID] = f
	c.mu.Unlock()

	go func() {
		conn, err := srv.conectarDestino(host, puerto)
		if err != nil {
			srv.ct.flujosFallo.Add(1)
			if srv.quitarFlujo(c, f) {
				c.encolarControl(tramaOPENFAIL, streamID, nil)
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
		if !c.encolar(hacerTrama(tramaOPENOK, streamID, nil), f) {
			f.muEscritura.Unlock()
			srv.quitarFlujo(c, f)
			return
		}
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
					if srv.quitarFlujo(c, f) {
						c.encolarControl(tramaCLOSE, streamID, nil)
					}
					return
				}
			}
		}
		f.muEscritura.Unlock()
		srv.leerFlujo(c, f, conn)
	}()
}

func escribirConn(conn net.Conn, datos []byte) bool {
	conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
	_, err := conn.Write(datos)
	conn.SetWriteDeadline(time.Time{})
	return err == nil
}

func (srv *servidor) escribirFlujo(c *conexion, streamID uint32, payload []byte) {
	f := c.buscarFlujo(streamID)
	if f == nil {
		c.encolarControl(tramaCLOSE, streamID, nil)
		return
	}
	if len(payload) == 0 {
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
		if f.pendBytes+len(payload) > maxPendiente {
			f.mu.Unlock()
			f.muEscritura.Unlock()
			if srv.quitarFlujo(c, f) {
				c.encolarControl(tramaCLOSE, streamID, nil)
			}
			return
		}
		f.pendiente = append(f.pendiente, append([]byte(nil), payload...))
		f.pendBytes += len(payload)
		f.mu.Unlock()
		f.muEscritura.Unlock()
		return
	}
	conn := f.conn
	f.mu.Unlock()
	ok := conn != nil && escribirConn(conn, payload)
	f.muEscritura.Unlock()
	if !ok && srv.quitarFlujo(c, f) {
		c.encolarControl(tramaCLOSE, streamID, nil)
	}
}

// leerFlujo pasa la bajada del destino a la cola de la conexion
// en tramas DATA; al terminar (EOF o error) avisa CLOSE una vez.
func (srv *servidor) leerFlujo(c *conexion, f *flujo, conn net.Conn) {
	buf := make([]byte, trozoBajada)
	for {
		n, err := conn.Read(buf)
		if n > 0 {
			trama := hacerTrama(tramaDATA, f.id, buf[:n])
			if !c.encolar(trama, f) {
				return
			}
		}
		if err != nil {
			if srv.quitarFlujo(c, f) {
				c.encolarControl(tramaCLOSE, f.id, nil)
			}
			return
		}
	}
}

// certificadoAutofirmado genera el certificado TLS interno al
// arrancar. Solo lo ve Nginx en 127.0.0.1 con grpc_ssl_verify
// off: su identidad no importa, solo hace falta TLS para que
// net/http active HTTP/2 (ALPN h2) sin x/net.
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

// servidorHTTP arma el http.Server con TLS y ALPN h2. Sin
// ReadTimeout ni WriteTimeout: el stream es largo por diseno
// (Nginx corta con grpc_read_timeout si el cliente muere).
func (srv *servidor) servidorHTTP() (*http.Server, error) {
	certificado, err := certificadoAutofirmado()
	if err != nil {
		return nil, err
	}
	return &http.Server{
		Handler:           http.HandlerFunc(srv.atender),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    16384,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{certificado},
			MinVersion:   tls.VersionTLS12,
			NextProtos:   []string{"h2"},
		},
	}, nil
}

func main() {
	cfg := configDefecto()
	flag.IntVar(&cfg.port, "port", cfg.port, "puerto interno en 127.0.0.1")
	flag.StringVar(&cfg.route, "route", cfg.route, "ruta propia que deriva Nginx")
	flag.StringVar(&cfg.tokenFile, "token-file", cfg.tokenFile, "archivo del token")
	flag.IntVar(&cfg.maxGlobal, "max-global", cfg.maxGlobal, "limite global de conexiones")
	flag.IntVar(&cfg.maxIP, "max-ip", cfg.maxIP, "limite de conexiones por IP")
	flag.IntVar(&cfg.maxStreams, "max-streams", cfg.maxStreams, "flujos maximos por conexion")
	flag.IntVar(&cfg.maxStreamsGlob, "max-streams-global", cfg.maxStreamsGlob, "flujos maximos globales")
	flag.IntVar(&cfg.dialSegundos, "dial-timeout", cfg.dialSegundos, "segundos para conectar al destino")
	flag.IntVar(&cfg.allowPrivate, "allow-private", 0, "1 = permitir destinos privados/loopback (solo pruebas)")
	flag.Parse()
	if !strings.HasPrefix(cfg.route, "/") {
		cfg.route = "/" + cfg.route
	}
	if cfg.port < 1 || cfg.port > 65535 || cfg.maxGlobal < 1 ||
		cfg.maxIP < 1 || cfg.maxStreams < 1 || cfg.maxStreamsGlob < 1 ||
		cfg.dialSegundos < 1 {
		registrar("configuracion invalida")
		os.Exit(1)
	}

	srv := nuevoServidor(cfg)
	httpSrv, err := srv.servidorHTTP()
	if err != nil {
		registrar("no se pudo generar el certificado interno: %v", err)
		os.Exit(1)
	}
	escucha, err := net.Listen("tcp",
		net.JoinHostPort("127.0.0.1", strconv.Itoa(cfg.port)))
	if err != nil {
		registrar("no se pudo escuchar en 127.0.0.1:%d: %v", cfg.port, err)
		os.Exit(1)
	}
	// Conteos cada minuto; sin token, IP ni destinos.
	go func() {
		reloj := time.NewTicker(time.Minute)
		defer reloj.Stop()
		for range reloj.C {
			srv.mu.Lock()
			conexiones := len(srv.conexiones)
			srv.mu.Unlock()
			registrar("conteos peticiones=%d rechazadas=%d conexiones=%d "+
				"total_conexiones=%d flujos=%d flujos_ok=%d flujos_fallo=%d "+
				"subida=%d bajada=%d",
				srv.ct.peticiones.Load(), srv.ct.rechazadas.Load(), conexiones,
				srv.ct.conexiones.Load(), srv.flujosGlobales.Load(),
				srv.ct.flujosOK.Load(), srv.ct.flujosFallo.Load(),
				srv.ct.bytesSubida.Load(), srv.ct.bytesBajada.Load())
		}
	}()
	registrar("XH2 escuchando en 127.0.0.1:%d (TLS interno, HTTP/2)", cfg.port)
	// ServeTLS con el certificado ya en TLSConfig: activa h2.
	if err := httpSrv.ServeTLS(escucha, "", ""); err != nil {
		registrar("servidor detenido: %v", err)
		os.Exit(1)
	}
}

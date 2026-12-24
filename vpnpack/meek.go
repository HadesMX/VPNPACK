// MEEKTLS propio (Go, solo stdlib): tunel TCP multiplexado en
// peticiones POST HTTP, pensado para ir dentro de TLS tras Nginx
// (misma puerta 443 que SSL/V2Ray/WebSocket, separado por ruta).
//
// Contrato con el cliente:
//   - POST a la ruta propia (defecto /meektls). Cabeceras:
//     X-VPNPACK-Token (token secreto), X-Meek-Session (ID aleatorio
//     del cliente, 16-64 caracteres hex), X-Meek-Wait opcional
//     (ms de espera del poll, maximo 25000) y X-Meek-Poll: 1.
//   - El token vive en un archivo del servidor (defecto
//     /etc/vpnpack/meek.token, permisos 600) y se lee en cada
//     peticion, asi rotarlo surte efecto sin reiniciar.
//     Comparacion en tiempo constante. Sin token, token malo,
//     ruta distinta, metodo distinto o sesion invalida: 404
//     generico, igual que una ruta que no existe.
//   - Cuerpo = tramas binarias: tipo 1B, streamID 4B big-endian,
//     longitud 2B big-endian y payload. Tipos: 0 PAD (se ignora),
//     1 OPEN (payload: tipoDir 1B [1=IPv4 4B, 3=dominio len 1B +
//     bytes, 4=IPv6 16B] + puerto 2B BE), 2 DATA, 3 CLOSE,
//     4 OPEN_OK (servidor->cliente, sin payload), 5 OPEN_FAIL,
//     6 PING, 7 PONG.
//   - Respuesta 200 application/octet-stream con las tramas de
//     bajada encoladas de esa sesion. Si es poll y no hay datos,
//     espera hasta X-Meek-Wait o a que llegue un dato. Puede
//     llevar una trama PAD aleatoria de relleno.
//   - Escucha SOLO en 127.0.0.1; la puerta publica es Nginx, que
//     deriva la ruta hasta aqui y sobrescribe X-Real-IP (como solo
//     se escucha en local, nadie mas puede inyectarla).
//   - Sesiones con expiracion por inactividad; limites de
//     sesiones global/por IP, de peticiones concurrentes y de
//     flujos por sesion y globales; cuerpo maximo 1 MB.
//   - Los destinos privados/loopback se rechazan (el tunel es
//     para salir a Internet, no para tocar la red interna del
//     VPS) salvo --allow-private 1, pensado para pruebas locales.
//   - Registro sin secretos: solo conteos. Nunca token, sesion,
//     IP ni destinos.
//
// Uso:
//
//	meek --port 10004 --route /meektls \
//	     --token-file /etc/vpnpack/meek.token \
//	     [--max-global 128] [--max-ip 16] [--max-streams 64] [--pad 1]
package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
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
	tramaPAD      = 0
	tramaOPEN     = 1
	tramaDATA     = 2
	tramaCLOSE    = 3
	tramaOPENOK   = 4
	tramaOPENFAIL = 5
	tramaPING     = 6
	tramaPONG     = 7

	cabeceraTrama   = 7 // tipo 1B + streamID 4B + longitud 2B
	trozoBajada     = 16384
	maxColaSesion   = 4 << 20 // bajada encolada por sesion
	maxRespuesta    = 1 << 20 // tramas por respuesta (sin contar PAD)
	maxPendiente    = 1 << 20 // DATA en espera mientras conecta un flujo
	esperaPollMaxMs = 25000
)

func registrar(formato string, args ...interface{}) {
	// Solo conteos y estado: nunca token, sesion, IP ni destinos.
	fmt.Fprintf(os.Stderr, "%s %s\n",
		time.Now().Format("2006-01-02 15:04:05"),
		fmt.Sprintf(formato, args...))
}

type config struct {
	port            int
	route           string
	tokenFile       string
	maxGlobal       int // sesiones
	maxIP           int // sesiones por IP
	maxPeticiones   int // peticiones concurrentes
	maxPeticionesIP int
	maxStreams      int // flujos por sesion
	maxStreamsGlob  int
	maxBody         int64
	idleSegundos    int
	dialSegundos    int
	pad             int
	allowPrivate    int
}

func configDefecto() *config {
	return &config{
		port:            10004,
		route:           "/meektls",
		tokenFile:       "/etc/vpnpack/meek.token",
		maxGlobal:       128,
		maxIP:           16,
		maxPeticiones:   256,
		maxPeticionesIP: 32,
		maxStreams:      64,
		maxStreamsGlob:  1024,
		maxBody:         1 << 20,
		idleSegundos:    120,
		dialSegundos:    10,
		pad:             1,
	}
}

type contadores struct {
	peticiones  atomic.Int64
	rechazadas  atomic.Int64
	sesiones    atomic.Int64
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

type sesion struct {
	id string
	ip string
	// ultimoUso lo protege el mutex del servidor.
	ultimoUso time.Time

	mu        sync.Mutex
	flujos    map[uint32]*flujo
	cola      [][]byte
	colaBytes int
	cerrada   bool
	// cambiado se cierra (y se reemplaza) en cada cambio de la
	// cola o al cerrar: despierta a poll y a lectores bloqueados.
	cambiado chan struct{}
}

func nuevaSesion(id, ip string) *sesion {
	return &sesion{
		id:        id,
		ip:        ip,
		ultimoUso: time.Now(),
		flujos:    make(map[uint32]*flujo),
		cambiado:  make(chan struct{}),
	}
}

// avisarLocked despierta a todos los que esperan en la sesion.
func (s *sesion) avisarLocked() {
	close(s.cambiado)
	s.cambiado = make(chan struct{})
}

// encolar mete una trama de bajada. Si bloquear es true (DATA),
// espera a que haya sitio en la cola (contrapresion hacia el
// destino) o a que la sesion/el flujo se cierren. Las tramas de
// control no bloquean: son pocas y pequenas.
func (s *sesion) encolar(trama []byte, bloquear bool, f *flujo) bool {
	for {
		s.mu.Lock()
		if s.cerrada {
			s.mu.Unlock()
			return false
		}
		if !bloquear || s.colaBytes+len(trama) <= maxColaSesion ||
			len(s.cola) == 0 {
			s.cola = append(s.cola, trama)
			s.colaBytes += len(trama)
			s.avisarLocked()
			s.mu.Unlock()
			return true
		}
		espera := s.cambiado
		s.mu.Unlock()
		if f != nil && f.estaCerrado() {
			return false
		}
		<-espera
	}
}

func (s *sesion) encolarControl(tipo byte, streamID uint32, payload []byte) {
	s.encolar(hacerTrama(tipo, streamID, payload), false, nil)
}

// drenar saca tramas enteras de la cola hasta el tope dado
// (al menos una, si hay).
func (s *sesion) drenar(tope int) [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	var salida [][]byte
	total := 0
	for len(s.cola) > 0 {
		if len(salida) > 0 && total+len(s.cola[0]) > tope {
			break
		}
		salida = append(salida, s.cola[0])
		total += len(s.cola[0])
		s.colaBytes -= len(s.cola[0])
		s.cola[0] = nil
		s.cola = s.cola[1:]
	}
	if len(s.cola) == 0 {
		s.cola = nil
		s.colaBytes = 0
	}
	if len(salida) > 0 {
		s.avisarLocked() // hay sitio: despertar lectores
	}
	return salida
}

func (s *sesion) hayDatos() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.cola) > 0
}

// esperarDatos bloquea hasta que haya bajada encolada, se cierre
// la sesion o pase el plazo.
func (s *sesion) esperarDatos(plazo time.Duration) {
	limite := time.Now().Add(plazo)
	for {
		s.mu.Lock()
		if len(s.cola) > 0 || s.cerrada {
			s.mu.Unlock()
			return
		}
		espera := s.cambiado
		s.mu.Unlock()
		restante := time.Until(limite)
		if restante <= 0 {
			return
		}
		temporizador := time.NewTimer(restante)
		select {
		case <-espera:
			temporizador.Stop()
		case <-temporizador.C:
			return
		}
	}
}

// cerrar marca la sesion cerrada y cierra todos sus flujos.
func (s *sesion) cerrar() []*flujo {
	s.mu.Lock()
	if s.cerrada {
		s.mu.Unlock()
		return nil
	}
	s.cerrada = true
	flujos := make([]*flujo, 0, len(s.flujos))
	for _, f := range s.flujos {
		flujos = append(flujos, f)
	}
	s.flujos = make(map[uint32]*flujo)
	s.cola = nil
	s.colaBytes = 0
	s.avisarLocked()
	s.mu.Unlock()
	for _, f := range flujos {
		cerrarFlujo(f)
	}
	return flujos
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

func (s *sesion) buscarFlujo(id uint32) *flujo {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.flujos[id]
}

// ---------------- Servidor ----------------

type servidor struct {
	cfg *config
	ct  contadores

	mu       sync.Mutex
	sesiones map[string]*sesion
	porIP    map[string]int

	muPeticiones sync.Mutex
	peticiones   int
	peticionesIP map[string]int

	flujosGlobales atomic.Int64

	parar    chan struct{}
	pararUna sync.Once
}

func nuevoServidor(cfg *config) *servidor {
	srv := &servidor{
		cfg:          cfg,
		sesiones:     make(map[string]*sesion),
		porIP:        make(map[string]int),
		peticionesIP: make(map[string]int),
		parar:        make(chan struct{}),
	}
	go srv.barrerSesiones()
	return srv
}

func (srv *servidor) cerrar() {
	srv.pararUna.Do(func() { close(srv.parar) })
	srv.mu.Lock()
	sesiones := make([]*sesion, 0, len(srv.sesiones))
	for _, s := range srv.sesiones {
		sesiones = append(sesiones, s)
	}
	srv.sesiones = make(map[string]*sesion)
	srv.porIP = make(map[string]int)
	srv.mu.Unlock()
	for _, s := range sesiones {
		flujos := s.cerrar()
		srv.flujosGlobales.Add(-int64(len(flujos)))
	}
}

// barrerSesiones expira sesiones sin peticiones del cliente
// durante idleSegundos, cerrando sus flujos.
func (srv *servidor) barrerSesiones() {
	idle := time.Duration(srv.cfg.idleSegundos) * time.Second
	intervalo := idle / 4
	if intervalo > 10*time.Second {
		intervalo = 10 * time.Second
	}
	if intervalo < 10*time.Millisecond {
		intervalo = 10 * time.Millisecond
	}
	reloj := time.NewTicker(intervalo)
	defer reloj.Stop()
	for {
		select {
		case <-srv.parar:
			return
		case ahora := <-reloj.C:
			var expiradas []*sesion
			srv.mu.Lock()
			for id, s := range srv.sesiones {
				if ahora.Sub(s.ultimoUso) > idle {
					delete(srv.sesiones, id)
					if srv.porIP[s.ip] <= 1 {
						delete(srv.porIP, s.ip)
					} else {
						srv.porIP[s.ip]--
					}
					expiradas = append(expiradas, s)
				}
			}
			srv.mu.Unlock()
			for _, s := range expiradas {
				flujos := s.cerrar()
				srv.flujosGlobales.Add(-int64(len(flujos)))
			}
		}
	}
}

func (srv *servidor) obtenerSesion(id, ip string) (*sesion, bool) {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if s, ok := srv.sesiones[id]; ok {
		s.ultimoUso = time.Now()
		return s, true
	}
	if len(srv.sesiones) >= srv.cfg.maxGlobal ||
		srv.porIP[ip] >= srv.cfg.maxIP {
		return nil, false
	}
	s := nuevaSesion(id, ip)
	srv.sesiones[id] = s
	srv.porIP[ip]++
	srv.ct.sesiones.Add(1)
	return s, true
}

func (srv *servidor) tomarPeticion(ip string) bool {
	srv.muPeticiones.Lock()
	defer srv.muPeticiones.Unlock()
	if srv.peticiones >= srv.cfg.maxPeticiones ||
		srv.peticionesIP[ip] >= srv.cfg.maxPeticionesIP {
		return false
	}
	srv.peticiones++
	srv.peticionesIP[ip]++
	return true
}

func (srv *servidor) soltarPeticion(ip string) {
	srv.muPeticiones.Lock()
	defer srv.muPeticiones.Unlock()
	srv.peticiones--
	if srv.peticionesIP[ip] <= 1 {
		delete(srv.peticionesIP, ip)
	} else {
		srv.peticionesIP[ip]--
	}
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

func leerToken(ruta string) string {
	datos, err := os.ReadFile(ruta)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(datos))
}

func sesionValida(id string) bool {
	if len(id) < 16 || len(id) > 64 {
		return false
	}
	for _, c := range id {
		esHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
			(c >= 'A' && c <= 'F')
		if !esHex {
			return false
		}
	}
	return true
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
	tokenEsperado := leerToken(srv.cfg.tokenFile)
	tokenRecibido := r.Header.Get("X-VPNPACK-Token")
	sesionID := r.Header.Get("X-Meek-Session")
	if r.Method != http.MethodPost || r.URL.Path != srv.cfg.route ||
		tokenEsperado == "" ||
		!hmac.Equal([]byte(tokenRecibido), []byte(tokenEsperado)) ||
		!sesionValida(sesionID) {
		rechazar()
		return
	}
	ip := ipReal(r)
	if !srv.tomarPeticion(ip) {
		rechazar()
		return
	}
	defer srv.soltarPeticion(ip)
	s, ok := srv.obtenerSesion(sesionID, ip)
	if !ok {
		rechazar()
		return
	}
	cuerpo, err := io.ReadAll(http.MaxBytesReader(w, r.Body, srv.cfg.maxBody))
	if err != nil {
		rechazar()
		return
	}
	srv.ct.bytesSubida.Add(int64(len(cuerpo)))
	srv.procesarTramas(s, cuerpo)

	esPoll := r.Header.Get("X-Meek-Poll") == "1" ||
		strings.EqualFold(r.Header.Get("X-Meek-Poll"), "true")
	esperaMs := 0
	if v := strings.TrimSpace(r.Header.Get("X-Meek-Wait")); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			esperaMs = n
		}
	}
	if esperaMs < 0 {
		esperaMs = 0
	}
	if esperaMs > esperaPollMaxMs {
		esperaMs = esperaPollMaxMs
	}
	if esPoll && esperaMs > 0 && !s.hayDatos() {
		s.esperarDatos(time.Duration(esperaMs) * time.Millisecond)
		// El poll cuenta como actividad de la sesion.
		srv.mu.Lock()
		if actual, ok := srv.sesiones[sesionID]; ok && actual == s {
			s.ultimoUso = time.Now()
		}
		srv.mu.Unlock()
	}

	tramas := s.drenar(maxRespuesta)
	total := 0
	for _, t := range tramas {
		total += len(t)
	}
	if srv.cfg.pad != 0 {
		// Relleno aleatorio para que la respuesta no mida siempre igual.
		n := make([]byte, 1)
		rand.Read(n)
		relleno := make([]byte, 16+int(n[0]))
		rand.Read(relleno)
		pad := hacerTrama(tramaPAD, 0, relleno)
		tramas = append(tramas, pad)
		total += len(pad)
	}
	srv.ct.bytesBajada.Add(int64(total))
	w.Header().Set("Server", "nginx")
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Length", strconv.Itoa(total))
	w.WriteHeader(http.StatusOK)
	for _, t := range tramas {
		if _, err := w.Write(t); err != nil {
			return
		}
	}
}

// procesarTramas aplica las tramas de subida de un POST. Una
// trama truncada corta el resto del cuerpo (ya autenticado; no
// se revela nada) y los tipos desconocidos se saltan.
func (srv *servidor) procesarTramas(s *sesion, cuerpo []byte) {
	for len(cuerpo) >= cabeceraTrama {
		tipo := cuerpo[0]
		streamID := binary.BigEndian.Uint32(cuerpo[1:5])
		longitud := int(binary.BigEndian.Uint16(cuerpo[5:7]))
		if len(cuerpo) < cabeceraTrama+longitud {
			return
		}
		payload := cuerpo[cabeceraTrama : cabeceraTrama+longitud]
		cuerpo = cuerpo[cabeceraTrama+longitud:]
		switch tipo {
		case tramaPAD:
			// Ignorar.
		case tramaOPEN:
			srv.abrirFlujo(s, streamID, payload)
		case tramaDATA:
			srv.escribirFlujo(s, streamID, payload)
		case tramaCLOSE:
			if f := s.buscarFlujo(streamID); f != nil {
				srv.quitarFlujo(s, f)
			}
		case tramaPING:
			copia := append([]byte(nil), payload...)
			s.encolarControl(tramaPONG, streamID, copia)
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

func (srv *servidor) abrirFlujo(s *sesion, streamID uint32, payload []byte) {
	host, puerto, ok := analizarDestino(payload)
	if !ok {
		srv.ct.flujosFallo.Add(1)
		s.encolarControl(tramaOPENFAIL, streamID, nil)
		return
	}
	s.mu.Lock()
	if s.cerrada {
		s.mu.Unlock()
		return
	}
	if _, existe := s.flujos[streamID]; existe ||
		len(s.flujos) >= srv.cfg.maxStreams {
		s.mu.Unlock()
		srv.ct.flujosFallo.Add(1)
		s.encolarControl(tramaOPENFAIL, streamID, nil)
		return
	}
	if srv.flujosGlobales.Add(1) > int64(srv.cfg.maxStreamsGlob) {
		srv.flujosGlobales.Add(-1)
		s.mu.Unlock()
		srv.ct.flujosFallo.Add(1)
		s.encolarControl(tramaOPENFAIL, streamID, nil)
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
				s.encolarControl(tramaOPENFAIL, streamID, nil)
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
		s.encolarControl(tramaOPENOK, streamID, nil)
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
						s.encolarControl(tramaCLOSE, streamID, nil)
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
	conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
	_, err := conn.Write(datos)
	conn.SetWriteDeadline(time.Time{})
	return err == nil
}

func (srv *servidor) escribirFlujo(s *sesion, streamID uint32, payload []byte) {
	f := s.buscarFlujo(streamID)
	if f == nil {
		s.encolarControl(tramaCLOSE, streamID, nil)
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
			if srv.quitarFlujo(s, f) {
				s.encolarControl(tramaCLOSE, streamID, nil)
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
	if !ok && srv.quitarFlujo(s, f) {
		s.encolarControl(tramaCLOSE, streamID, nil)
	}
}

// leerFlujo pasa la bajada del destino a la cola de la sesion en
// tramas DATA; al terminar (EOF o error) avisa CLOSE una vez.
func (srv *servidor) leerFlujo(s *sesion, f *flujo, conn net.Conn) {
	buf := make([]byte, trozoBajada)
	for {
		n, err := conn.Read(buf)
		if n > 0 {
			trama := hacerTrama(tramaDATA, f.id, buf[:n])
			if !s.encolar(trama, true, f) {
				return
			}
		}
		if err != nil {
			if srv.quitarFlujo(s, f) {
				s.encolarControl(tramaCLOSE, f.id, nil)
			}
			return
		}
	}
}

func main() {
	cfg := configDefecto()
	flag.IntVar(&cfg.port, "port", cfg.port, "puerto interno en 127.0.0.1")
	flag.StringVar(&cfg.route, "route", cfg.route, "ruta propia que deriva Nginx")
	flag.StringVar(&cfg.tokenFile, "token-file", cfg.tokenFile, "archivo del token")
	flag.IntVar(&cfg.maxGlobal, "max-global", cfg.maxGlobal, "limite global de sesiones")
	flag.IntVar(&cfg.maxIP, "max-ip", cfg.maxIP, "limite de sesiones por IP")
	flag.IntVar(&cfg.maxPeticiones, "max-requests", cfg.maxPeticiones, "peticiones concurrentes")
	flag.IntVar(&cfg.maxPeticionesIP, "max-requests-ip", cfg.maxPeticionesIP, "peticiones concurrentes por IP")
	flag.IntVar(&cfg.maxStreams, "max-streams", cfg.maxStreams, "flujos maximos por sesion")
	flag.IntVar(&cfg.maxStreamsGlob, "max-streams-global", cfg.maxStreamsGlob, "flujos maximos globales")
	flag.Int64Var(&cfg.maxBody, "max-body", cfg.maxBody, "tamano maximo del cuerpo")
	flag.IntVar(&cfg.idleSegundos, "session-idle", cfg.idleSegundos, "segundos de inactividad antes de expirar la sesion")
	flag.IntVar(&cfg.dialSegundos, "dial-timeout", cfg.dialSegundos, "segundos para conectar al destino")
	flag.IntVar(&cfg.pad, "pad", cfg.pad, "1 = relleno PAD aleatorio en la respuesta")
	flag.IntVar(&cfg.allowPrivate, "allow-private", 0, "1 = permitir destinos privados/loopback (solo pruebas)")
	flag.Parse()
	if !strings.HasPrefix(cfg.route, "/") {
		cfg.route = "/" + cfg.route
	}
	if cfg.port < 1 || cfg.port > 65535 || cfg.maxGlobal < 1 ||
		cfg.maxIP < 1 || cfg.maxStreams < 1 || cfg.idleSegundos < 1 {
		registrar("configuracion invalida")
		os.Exit(1)
	}

	srv := nuevoServidor(cfg)
	httpSrv := &http.Server{
		Addr:              net.JoinHostPort("127.0.0.1", strconv.Itoa(cfg.port)),
		Handler:           http.HandlerFunc(srv.atender),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16384,
	}
	// Conteos cada minuto; sin token, sesion, IP ni destinos.
	go func() {
		reloj := time.NewTicker(time.Minute)
		defer reloj.Stop()
		for range reloj.C {
			srv.mu.Lock()
			sesiones := len(srv.sesiones)
			srv.mu.Unlock()
			registrar("conteos peticiones=%d rechazadas=%d sesiones=%d "+
				"flujos=%d flujos_ok=%d flujos_fallo=%d subida=%d bajada=%d",
				srv.ct.peticiones.Load(), srv.ct.rechazadas.Load(), sesiones,
				srv.flujosGlobales.Load(), srv.ct.flujosOK.Load(),
				srv.ct.flujosFallo.Load(), srv.ct.bytesSubida.Load(),
				srv.ct.bytesBajada.Load())
		}
	}()
	registrar("MEEKTLS escuchando en 127.0.0.1:%d", cfg.port)
	if err := httpSrv.ListenAndServe(); err != nil {
		registrar("servidor detenido: %v", err)
		os.Exit(1)
	}
}

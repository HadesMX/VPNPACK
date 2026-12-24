// Frente unico TLS propio (Go, solo stdlib): una sola puerta
// publica (defecto 443) con SNI y Host libres para todos los
// protocolos que antes compartian el 443 tras Nginx/stunnel.
//
// Como separa cada conexion, sin mirar nunca el SNI:
//
//   - Mira el ALPN del ClientHello sin consumirlo (los bytes se
//     reinyectan tal cual si hay que relevar en crudo). Si el
//     cliente ofrece SOLO "h2" (la app XH2; un navegador ofrece
//     "h2" y "http/1.1"), la conexion TLS cruda se releva a
//     --h2-backend (el Nginx interno que sirve XH2 por gRPC con
//     default_server, SNI libre): ahi la ruta decide y una ruta
//     inactiva o desconocida da su 404.
//   - Si ofrece "http/1.1" o no ofrece ALPN, aqui se termina el
//     TLS (ALPN "http/1.1" si lo ofrecio) con cualquier SNI y se
//     mira el contenido ya descifrado:
//   - "SSH-..." -> releva a 127.0.0.1:<destino SSH> si SSL
//     esta activo. Un cliente SSH puede esperar el banner
//     del servidor antes de mandar el suyo (JSch lo hace),
//     asi que si tras el handshake no llega nada en un
//     instante y SSL esta activo, tambien se releva a SSH:
//     los clientes HTTP mandan su peticion al momento.
//   - HTTP/1.1 -> se parsea linea de peticion y cabeceras
//     (maximo 64K) y la ruta exacta decide el backend
//     interno segun la configuracion activa. Se releva en
//     crudo reinyectando la peticion, sustituyendo
//     X-Real-IP y X-Forwarded-For por la IP real (nadie
//     puede inyectarlas) y conservando Host y el resto.
//     Ruta desconocida o inactiva: 404 generico.
//   - XH2 por HTTP/1.1 no entra: solo por "h2" en crudo.
//
// La configuracion se lee en cada conexion de --conf, asi
// activar o desactivar un protocolo surte efecto sin reiniciar:
//
//	ssl.nginx      "puerto interno destino activo"
//	ws.nginx       "ruta interno activo propio"
//	meektls.nginx  "ruta interno activo propio"
//	xh2.nginx      "ruta interno activo propio" (solo h2 crudo)
//	xless.nginx    "ruta interno activo propio ..."
//	wgws.nginx     "ruta interno activo propio ..."
//	v2ray.nginx    "puerto dominio tls"
//	v2ray.puertos  "pvless pvmess" (defecto 10001/10002)
//
// Las rutas /vless y /vmess solo entran si v2ray.nginx marca
// tls=1. El puerto publico/propio guardado en esos archivos no
// se usa aqui: este frente es la puerta TLS que se le diga con
// --port y sirve todas las rutas activas.
//
// Certificado: si v2ray.nginx marca tls=1 y existe el de
// Let's Encrypt del dominio, se usa ese y se recarga si cambia
// su fecha (renovacion sin reiniciar). Si no, uno autofirmado
// persistente en <conf>/frente.pem (certificado y clave, 600),
// generado la primera vez. El subcomando "pin" imprime el
// SHA-256 en hex del certificado que se presentaria, para el
// pin (pinnedPeerCertSha256) de los enlaces V2Ray con SNI libre.
//
// Limites global y por IP, timeouts de handshake y cabeceras,
// relevo bidireccional con half-close. Registro sin secretos:
// nunca SNI, Host, ruta ni token; solo conteos y errores
// genericos con freno anti-inundacion.
//
// Uso:
//
//	frente --port 443 --conf /etc/vpnpack \
//	       --h2-backend 127.0.0.1:10443 \
//	       [--max-global 512] [--max-ip 64]
//	frente pin --conf /etc/vpnpack
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	maxCabecerasFrente   = 64 * 1024
	maxClientHelloFrente = 64 * 1024

	timeoutHandshakeFrente = 10 * time.Second
	timeoutCabecerasFrente = 15 * time.Second
	timeoutDialFrente      = 5 * time.Second
	// Espera del primer contenido tras el TLS antes de suponer
	// un cliente SSH que aguarda el banner del servidor.
	esperaSSHFrente = 1 * time.Second
)

var respuesta404Frente = []byte(
	"HTTP/1.1 404 Not Found\r\n" +
		"Server: nginx\r\n" +
		"Content-Type: text/html\r\n" +
		"Content-Length: 146\r\n" +
		"Connection: close\r\n" +
		"\r\n" +
		"<html>\r\n<head><title>404 Not Found</title></head>\r\n" +
		"<body>\r\n<center><h1>404 Not Found</h1></center>\r\n" +
		"<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n")

func main() {
	os.Exit(ejecutarFrente(os.Args[1:], os.Stdout, os.Stderr))
}

func ejecutarFrente(args []string, salida, errores io.Writer) int {
	// Subcomando pin, antes o despues de las banderas.
	if len(args) > 0 && args[0] == "pin" {
		fs := flag.NewFlagSet("frente pin", flag.ContinueOnError)
		fs.SetOutput(errores)
		conf := fs.String("conf", "/etc/vpnpack", "directorio de configuracion")
		leDir := fs.String("le-dir", "/etc/letsencrypt/live", "directorio de certificados Let's Encrypt")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if fs.NArg() != 0 {
			fmt.Fprintln(errores, "uso: frente pin [--conf /etc/vpnpack]")
			return 2
		}
		return imprimirPinFrente(*conf, *leDir, salida, errores)
	}

	fs := flag.NewFlagSet("frente", flag.ContinueOnError)
	fs.SetOutput(errores)
	puerto := fs.Int("port", 443, "puerto TLS publico")
	conf := fs.String("conf", "/etc/vpnpack", "directorio de configuracion")
	h2Backend := fs.String("h2-backend", "127.0.0.1:10443", "backend TLS interno para clientes solo-h2")
	maxGlobal := fs.Int("max-global", 512, "maximo de conexiones simultaneas")
	maxIP := fs.Int("max-ip", 64, "maximo de conexiones simultaneas por IP")
	leDir := fs.String("le-dir", "/etc/letsencrypt/live", "directorio de certificados Let's Encrypt")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() == 1 && fs.Arg(0) == "pin" {
		return imprimirPinFrente(*conf, *leDir, salida, errores)
	}
	if fs.NArg() != 0 || *puerto < 0 || *puerto > 65535 ||
		*maxGlobal < 1 || *maxIP < 1 || !direccionValidaFrente(*h2Backend) {
		fmt.Fprintln(errores, "uso: frente [--port 443] [--conf /etc/vpnpack] "+
			"[--h2-backend 127.0.0.1:10443] [--max-global 512] [--max-ip 64]")
		fmt.Fprintln(errores, "     frente pin [--conf /etc/vpnpack]")
		return 2
	}

	servidor := nuevoServidorFrente(*conf, *h2Backend)
	servidor.certs.leDir = *leDir
	servidor.limites.maxGlobal = *maxGlobal
	servidor.limites.maxIP = *maxIP
	servidor.registro = errores
	servidor.eventos.salida = errores

	// Falla pronto si no hay certificado utilizable (y de paso
	// genera el autofirmado persistente la primera vez).
	if _, err := servidor.certs.obtener(); err != nil {
		fmt.Fprintln(errores, "frente: no se pudo preparar el certificado")
		return 1
	}
	ln, err := net.Listen("tcp", net.JoinHostPort("", strconv.Itoa(*puerto)))
	if err != nil {
		fmt.Fprintln(errores, "frente: no se pudo escuchar en el puerto pedido")
		return 1
	}
	fmt.Fprintf(errores, "%s frente escuchando puerto=%d\n",
		time.Now().Format("2006-01-02 15:04:05"),
		ln.Addr().(*net.TCPAddr).Port)
	if err := servidor.servir(ln); err != nil {
		fmt.Fprintln(errores, "frente: el servidor se detuvo con un error")
		return 1
	}
	return 0
}

func imprimirPinFrente(conf, leDir string, salida, errores io.Writer) int {
	pin, err := pinCertificadoFrente(conf, leDir)
	if err != nil {
		fmt.Fprintln(errores, "frente: no se pudo preparar el certificado")
		return 1
	}
	fmt.Fprintln(salida, pin)
	return 0
}

// pinCertificadoFrente es el SHA-256 en hex minuscula del
// certificado que el frente presentaria ahora mismo.
func pinCertificadoFrente(conf, leDir string) (string, error) {
	proveedor := &proveedorCertFrente{confDir: conf, leDir: leDir}
	cert, err := proveedor.obtener()
	if err != nil {
		return "", err
	}
	if len(cert.Certificate) == 0 {
		return "", errors.New("certificado vacio")
	}
	suma := sha256.Sum256(cert.Certificate[0])
	return hex.EncodeToString(suma[:]), nil
}

func direccionValidaFrente(direccion string) bool {
	host, puerto, err := net.SplitHostPort(direccion)
	if err != nil || host == "" {
		return false
	}
	n, err := strconv.Atoi(puerto)
	return err == nil && n >= 1 && n <= 65535
}

// ---------- Configuracion leida por conexion ----------

type confFrente struct {
	sshActivo  bool
	sshDestino int
	// rutas exactas activas -> puerto interno en 127.0.0.1
	rutas map[string]int
}

func camposFrente(ruta string) []string {
	f, err := os.Open(ruta)
	if err != nil {
		return nil
	}
	defer f.Close()
	datos, err := io.ReadAll(io.LimitReader(f, 4096))
	if err != nil {
		return nil
	}
	return strings.Fields(string(datos))
}

func campoFrente(campos []string, i int) string {
	if i < len(campos) {
		return campos[i]
	}
	return ""
}

func puertoFrente(s string, defecto int) int {
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 65535 {
		return defecto
	}
	return n
}

// leerConfFrente arma la foto de rutas activas de este momento.
func leerConfFrente(confDir string) confFrente {
	conf := confFrente{sshDestino: 22, rutas: map[string]int{}}

	ssl := camposFrente(filepath.Join(confDir, "ssl.nginx"))
	conf.sshDestino = puertoFrente(campoFrente(ssl, 2), 22)
	conf.sshActivo = campoFrente(ssl, 3) == "1"

	// Rutas HTTP/1.1 activas. xh2.nginx no va aqui a proposito:
	// XH2 solo entra por el relevo crudo de clientes solo-h2.
	for _, archivo := range []string{
		"ws.nginx", "meektls.nginx", "xless.nginx", "wgws.nginx",
	} {
		cs := camposFrente(filepath.Join(confDir, archivo))
		ruta := campoFrente(cs, 0)
		interno := puertoFrente(campoFrente(cs, 1), 0)
		if campoFrente(cs, 2) != "1" || interno == 0 ||
			!strings.HasPrefix(ruta, "/") {
			continue
		}
		if _, existe := conf.rutas[ruta]; !existe {
			conf.rutas[ruta] = interno
		}
	}

	// V2Ray solo si su sitio es TLS: en claro era el puerto 80.
	v2 := camposFrente(filepath.Join(confDir, "v2ray.nginx"))
	if campoFrente(v2, 2) == "1" {
		puertos := camposFrente(filepath.Join(confDir, "v2ray.puertos"))
		pvless := puertoFrente(campoFrente(puertos, 0), 10001)
		pvmess := puertoFrente(campoFrente(puertos, 1), 0)
		if pvmess == 0 {
			pvmess = pvless + 1 // 10002 con los valores por defecto
			if pvmess > 65535 {
				pvmess = 10002
			}
		}
		if _, existe := conf.rutas["/vless"]; !existe {
			conf.rutas["/vless"] = pvless
		}
		if _, existe := conf.rutas["/vmess"]; !existe {
			conf.rutas["/vmess"] = pvmess
		}
	}
	return conf
}

// ---------- Certificado ----------

type proveedorCertFrente struct {
	confDir string
	leDir   string

	mu    sync.Mutex
	clave string // fuente + fechas + tamanos de lo cacheado
	cert  *tls.Certificate
}

// obtener devuelve el certificado a presentar ahora: el de
// Let's Encrypt si v2ray.nginx marca TLS con dominio y existe,
// recargado si cambia su fecha; si no, el autofirmado
// persistente de <conf>/frente.pem.
func (p *proveedorCertFrente) obtener() (*tls.Certificate, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if crt, clave := p.fuenteLetsEncrypt(); crt != "" {
		if cert, err := p.cargar(crt, clave); err == nil {
			return cert, nil
		}
		// Existe pero no carga (a medias de una renovacion, por
		// ejemplo): se sigue con el autofirmado antes que caer.
		p.clave, p.cert = "", nil
	}
	ruta := filepath.Join(p.confDir, "frente.pem")
	if err := asegurarAutofirmadoFrente(p.confDir, ruta); err != nil {
		return nil, err
	}
	cert, err := p.cargar(ruta, ruta)
	if err != nil {
		// Persistente pero ilegible: se regenera una vez.
		if err := generarAutofirmadoFrente(p.confDir, ruta); err != nil {
			return nil, err
		}
		p.clave, p.cert = "", nil
		return p.cargar(ruta, ruta)
	}
	return cert, nil
}

func (p *proveedorCertFrente) fuenteLetsEncrypt() (crt, clave string) {
	v2 := camposFrente(filepath.Join(p.confDir, "v2ray.nginx"))
	dominio := campoFrente(v2, 1)
	if campoFrente(v2, 2) != "1" || !dominioValidoFrente(dominio) {
		return "", ""
	}
	crt = filepath.Join(p.leDir, dominio, "fullchain.pem")
	clave = filepath.Join(p.leDir, dominio, "privkey.pem")
	if _, err := os.Stat(crt); err != nil {
		return "", ""
	}
	if _, err := os.Stat(clave); err != nil {
		return "", ""
	}
	return crt, clave
}

func dominioValidoFrente(dominio string) bool {
	if dominio == "" || dominio == "-" || len(dominio) > 253 ||
		strings.HasPrefix(dominio, ".") || strings.HasSuffix(dominio, ".") {
		return false
	}
	for _, etiqueta := range strings.Split(dominio, ".") {
		if etiqueta == "" || len(etiqueta) > 63 ||
			strings.HasPrefix(etiqueta, "-") || strings.HasSuffix(etiqueta, "-") {
			return false
		}
		for _, c := range etiqueta {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
				c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// cargar usa la cache si la fuente no cambio de fecha ni tamano.
func (p *proveedorCertFrente) cargar(crt, clave string) (*tls.Certificate, error) {
	claveCache := crt + "|" + clave
	for _, ruta := range []string{crt, clave} {
		info, err := os.Stat(ruta)
		if err != nil {
			return nil, err
		}
		claveCache += fmt.Sprintf("|%d|%d", info.ModTime().UnixNano(), info.Size())
	}
	if p.cert != nil && p.clave == claveCache {
		return p.cert, nil
	}
	cert, err := tls.LoadX509KeyPair(crt, clave)
	if err != nil {
		return nil, err
	}
	if cert.Leaf == nil && len(cert.Certificate) > 0 {
		hoja, err := x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return nil, err
		}
		cert.Leaf = hoja
	}
	p.clave, p.cert = claveCache, &cert
	return p.cert, nil
}

func asegurarAutofirmadoFrente(confDir, ruta string) error {
	if info, err := os.Stat(ruta); err == nil && info.Size() > 0 {
		// La clave privada vive en el mismo archivo: 600 siempre.
		_ = os.Chmod(ruta, 0o600)
		return nil
	}
	return generarAutofirmadoFrente(confDir, ruta)
}

// generarAutofirmadoFrente crea un ECDSA P-256 autofirmado de
// larga vida y lo deja en ruta con permisos 600, de forma
// atomica para que nadie lea un archivo a medias.
func generarAutofirmadoFrente(confDir, ruta string) error {
	if err := os.MkdirAll(confDir, 0o700); err != nil {
		return err
	}
	clave, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return err
	}
	ahora := time.Now()
	plantilla := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "vpnpack.local"},
		DNSNames:     []string{"vpnpack.local", "localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		NotBefore:    ahora.Add(-time.Hour),
		NotAfter:     ahora.AddDate(10, 0, 0),
		// Autofirmado que tambien es su propia raiz, como el que
		// genera openssl para Hysteria2: con el pin, el cliente
		// lo acepta con cualquier SNI.
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, plantilla, plantilla,
		&clave.PublicKey, clave)
	if err != nil {
		return err
	}
	claveDER, err := x509.MarshalECPrivateKey(clave)
	if err != nil {
		return err
	}
	var contenido bytes.Buffer
	if err := pem.Encode(&contenido, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
		return err
	}
	if err := pem.Encode(&contenido, &pem.Block{Type: "EC PRIVATE KEY", Bytes: claveDER}); err != nil {
		return err
	}

	temporal, err := os.CreateTemp(confDir, ".frente-*.pem")
	if err != nil {
		return err
	}
	nombreTemporal := temporal.Name()
	defer os.Remove(nombreTemporal)
	if err := temporal.Chmod(0o600); err != nil {
		temporal.Close()
		return err
	}
	if _, err := temporal.Write(contenido.Bytes()); err != nil {
		temporal.Close()
		return err
	}
	if err := temporal.Close(); err != nil {
		return err
	}
	if err := os.Rename(nombreTemporal, ruta); err != nil {
		return err
	}
	return os.Chmod(ruta, 0o600)
}

// ---------- Limites y registro ----------

type limitesFrente struct {
	mu        sync.Mutex
	global    int
	porIP     map[string]int
	maxGlobal int
	maxIP     int
}

func (l *limitesFrente) adquirir(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.global >= l.maxGlobal || l.porIP[ip] >= l.maxIP {
		return false
	}
	l.global++
	l.porIP[ip]++
	return true
}

func (l *limitesFrente) liberar(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.global > 0 {
		l.global--
	}
	if l.porIP[ip] <= 1 {
		delete(l.porIP, ip)
	} else {
		l.porIP[ip]--
	}
}

// registroFrente anota solo categorias y conteos, con freno:
// la primera vez de cada categoria y luego como mucho una
// linea cada 10 segundos con el total acumulado.
type registroFrente struct {
	mu        sync.Mutex
	salida    io.Writer
	conteos   map[string]int
	ultimo    map[string]time.Time
	intervalo time.Duration
}

func (r *registroFrente) evento(categoria string) {
	if r == nil || r.salida == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.conteos[categoria]++
	ahora := time.Now()
	if ultimo, ok := r.ultimo[categoria]; ok && ahora.Sub(ultimo) < r.intervalo {
		return
	}
	r.ultimo[categoria] = ahora
	fmt.Fprintf(r.salida, "%s frente %s total=%d\n",
		ahora.Format("2006-01-02 15:04:05"), categoria, r.conteos[categoria])
}

// ---------- Servidor ----------

type servidorFrente struct {
	confDir   string
	h2Backend string
	certs     *proveedorCertFrente
	limites   *limitesFrente
	registro  io.Writer

	timeoutHandshake time.Duration
	timeoutCabeceras time.Duration
	timeoutDial      time.Duration
	esperaSSH        time.Duration

	eventos *registroFrente
}

func nuevoServidorFrente(confDir, h2Backend string) *servidorFrente {
	s := &servidorFrente{
		confDir:          confDir,
		h2Backend:        h2Backend,
		certs:            &proveedorCertFrente{confDir: confDir, leDir: "/etc/letsencrypt/live"},
		limites:          &limitesFrente{porIP: map[string]int{}, maxGlobal: 512, maxIP: 64},
		registro:         os.Stderr,
		timeoutHandshake: timeoutHandshakeFrente,
		timeoutCabeceras: timeoutCabecerasFrente,
		timeoutDial:      timeoutDialFrente,
		esperaSSH:        esperaSSHFrente,
	}
	s.eventos = &registroFrente{
		salida:    os.Stderr,
		conteos:   map[string]int{},
		ultimo:    map[string]time.Time{},
		intervalo: 10 * time.Second,
	}
	return s
}

func (s *servidorFrente) evento(categoria string) {
	s.eventos.evento(categoria)
}

func (s *servidorFrente) servir(ln net.Listener) error {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if erroresTemporalesFrente(err) {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			return err
		}
		ip := ipRemotaFrente(conn.RemoteAddr())
		if !s.limites.adquirir(ip) {
			s.evento("limite")
			conn.Close()
			continue
		}
		go func() {
			defer s.limites.liberar(ip)
			defer conn.Close()
			s.manejar(conn, ip)
		}()
	}
}

func erroresTemporalesFrente(err error) bool {
	var errorRed net.Error
	return errors.As(err, &errorRed) && errorRed.Timeout()
}

func ipRemotaFrente(direccion net.Addr) string {
	if tcp, ok := direccion.(*net.TCPAddr); ok && tcp.IP != nil {
		return tcp.IP.String()
	}
	host, _, err := net.SplitHostPort(direccion.String())
	if err != nil {
		return direccion.String()
	}
	return host
}

// manejar atiende una conexion: foto de configuracion, vistazo
// al ALPN y, segun el caso, relevo crudo h2 o TLS terminado aqui.
func (s *servidorFrente) manejar(conn net.Conn, ip string) {
	conf := leerConfFrente(s.confDir)
	limiteHandshake := time.Now().Add(s.timeoutHandshake)
	_ = conn.SetDeadline(limiteHandshake)

	// Vistazo al ClientHello sin consumirlo: lo leido se
	// reinyecta delante de la conexion si hay que relevar o
	// terminar el TLS.
	leido, alpn, err := vistazoClientHelloFrente(conn)
	if err != nil {
		s.evento("handshake-invalido")
		return
	}
	reinyectada := &connPrefijoFrente{
		Conn:   conn,
		lector: io.MultiReader(bytes.NewReader(leido), conn),
	}

	soloH2 := false
	ofreceHTTP11 := false
	for _, protocolo := range alpn {
		switch protocolo {
		case "h2":
			soloH2 = true
		case "http/1.1":
			ofreceHTTP11 = true
		}
	}
	soloH2 = soloH2 && !ofreceHTTP11

	if soloH2 {
		// XH2: TLS crudo al Nginx interno, que separa por ruta.
		_ = conn.SetDeadline(time.Time{})
		backend, err := net.DialTimeout("tcp", s.h2Backend, s.timeoutDial)
		if err != nil {
			s.evento("backend-no-disponible")
			return
		}
		defer backend.Close()
		s.evento("h2")
		relevarFrente(reinyectada, reinyectada, backend, backend)
		return
	}

	cert, err := s.certs.obtener()
	if err != nil {
		s.evento("certificado")
		return
	}
	configTLS := &tls.Config{
		Certificates: []tls.Certificate{*cert},
		MinVersion:   tls.VersionTLS12,
		// Sin GetCertificate ni verificacion de SNI: cualquier
		// SNI (o ninguno) recibe el mismo certificado.
	}
	if ofreceHTTP11 {
		configTLS.NextProtos = []string{"http/1.1"}
	}
	// Si no ofrecio http/1.1 no se anuncia ALPN: un cliente SSH
	// con otro ALPN o sin el entra igual.
	conexionTLS := tls.Server(reinyectada, configTLS)
	_ = conn.SetDeadline(limiteHandshake)
	ctx, cancelar := context.WithDeadline(context.Background(), limiteHandshake)
	err = conexionTLS.HandshakeContext(ctx)
	cancelar()
	if err != nil {
		s.evento("handshake-invalido")
		return
	}
	_ = conn.SetDeadline(time.Time{})
	s.manejarDescifrada(conexionTLS, conf, ip)
}

// manejarDescifrada decide SSH o HTTP mirando el contenido.
func (s *servidorFrente) manejarDescifrada(conn *tls.Conn, conf confFrente, ip string) {
	lector := bufio.NewReaderSize(conn, 4096)

	espera := s.timeoutCabeceras
	if conf.sshActivo {
		espera = s.esperaSSH
	}
	_ = conn.SetReadDeadline(time.Now().Add(espera))
	primeros, err := lector.Peek(4)
	if err != nil {
		enBuffer := lector.Buffered()
		if enBuffer > 0 {
			primeros, _ = lector.Peek(enBuffer)
		}
		switch {
		case enBuffer > 0 && esPrefijoSSHFrente(primeros):
			// Banner SSH a medias y luego silencio: es SSH.
			s.relevarSSH(conn, lector, conf)
			return
		case enBuffer == 0 && conf.sshActivo && esTimeoutFrente(err):
			// Nada tras el handshake: cliente SSH esperando el
			// banner del servidor.
			s.relevarSSH(conn, lector, conf)
			return
		case enBuffer == 0:
			s.evento("sin-contenido")
			return
		}
		// Algo que no es SSH llego a medias: se trata como HTTP
		// y el parseo de cabeceras decidira con su timeout.
	} else if string(primeros) == "SSH-" {
		s.relevarSSH(conn, lector, conf)
		return
	}

	_ = conn.SetReadDeadline(time.Now().Add(s.timeoutCabeceras))
	lineas, ruta, ok := leerPeticionHTTPFrente(lector)
	if !ok {
		s.evento("peticion-invalida")
		s.responder404(conn, lector)
		return
	}
	interno, activa := conf.rutas[ruta]
	if !activa {
		s.evento("ruta-no-activa")
		s.responder404(conn, lector)
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	backend, err := net.DialTimeout("tcp",
		net.JoinHostPort("127.0.0.1", strconv.Itoa(interno)), s.timeoutDial)
	if err != nil {
		s.evento("backend-no-disponible")
		s.responder404(conn, lector)
		return
	}
	defer backend.Close()
	if _, err := backend.Write(reinyectarCabecerasFrente(lineas, ip)); err != nil {
		s.evento("backend-no-disponible")
		return
	}
	s.evento("http")
	relevarFrente(conn, lector, backend, backend)
}

func esPrefijoSSHFrente(datos []byte) bool {
	return len(datos) > 0 && len(datos) <= 4 &&
		bytes.HasPrefix([]byte("SSH-"), datos)
}

func esTimeoutFrente(err error) bool {
	var errorRed net.Error
	return errors.As(err, &errorRed) && errorRed.Timeout()
}

func (s *servidorFrente) relevarSSH(conn *tls.Conn, lector *bufio.Reader, conf confFrente) {
	_ = conn.SetReadDeadline(time.Time{})
	if !conf.sshActivo {
		s.evento("ssh-no-activo")
		return
	}
	backend, err := net.DialTimeout("tcp",
		net.JoinHostPort("127.0.0.1", strconv.Itoa(conf.sshDestino)), s.timeoutDial)
	if err != nil {
		s.evento("backend-no-disponible")
		return
	}
	defer backend.Close()
	s.evento("ssh")
	relevarFrente(conn, lector, backend, backend)
}

func (s *servidorFrente) responder404(conn *tls.Conn, lector *bufio.Reader) {
	_ = conn.SetWriteDeadline(time.Now().Add(s.timeoutDial))
	_, _ = conn.Write(respuesta404Frente)
	_ = conn.CloseWrite()
	// Drenar un poco lo que el cliente ya hubiera mandado para
	// que el cierre no le borre la respuesta con un RST.
	_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	_, _ = io.Copy(io.Discard, io.LimitReader(lector, 64*1024))
}

// relevarFrente copia en ambos sentidos con half-close: cuando
// un sentido termina, se cierra la escritura hacia el otro lado
// y se sigue leyendo la respuesta hasta que tambien termine.
func relevarFrente(a net.Conn, lectorA io.Reader, b net.Conn, lectorB io.Reader) {
	var wg sync.WaitGroup
	wg.Add(2)
	copiar := func(dstino net.Conn, origen io.Reader, otro net.Conn) {
		defer wg.Done()
		_, err := io.CopyBuffer(dstino, origen, make([]byte, 32*1024))
		if err != nil {
			// Error en un sentido: cerrar ambos para desbloquear
			// el otro en vez de esperar para siempre.
			a.Close()
			b.Close()
			return
		}
		cerrarEscrituraFrente(dstino)
		_ = otro
	}
	go copiar(b, lectorA, a)
	go copiar(a, lectorB, b)
	wg.Wait()
	a.Close()
	b.Close()
}

func cerrarEscrituraFrente(conn net.Conn) {
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

// connPrefijoFrente reinyecta los bytes ya leidos del
// ClientHello delante del resto de la conexion.
type connPrefijoFrente struct {
	net.Conn
	lector io.Reader
}

func (c *connPrefijoFrente) Read(p []byte) (int, error) {
	return c.lector.Read(p)
}

func (c *connPrefijoFrente) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// ---------- Vistazo al ClientHello ----------

// vistazoClientHelloFrente lee el o los records del
// ClientHello y devuelve todos los bytes leidos (para
// reinyectarlos) y la lista ALPN ofrecida. No interpreta el
// SNI. Si algo no cuadra, la lista sale vacia y el handshake
// TLS de despues ya rechazara lo que no sea TLS de verdad;
// solo se corta aqui si ni siquiera parece un record TLS.
func vistazoClientHelloFrente(conn net.Conn) (leido []byte, alpn []string, err error) {
	var mensaje []byte // handshake reensamblado
	for {
		cabecera := make([]byte, 5)
		if _, err := io.ReadFull(conn, cabecera); err != nil {
			return nil, nil, err
		}
		leido = append(leido, cabecera...)
		if cabecera[0] != 22 || cabecera[1] != 3 {
			return nil, nil, errors.New("no es un record TLS")
		}
		longitud := int(binary.BigEndian.Uint16(cabecera[3:5]))
		if longitud == 0 || longitud > 18432 {
			return nil, nil, errors.New("record TLS invalido")
		}
		carga := make([]byte, longitud)
		if _, err := io.ReadFull(conn, carga); err != nil {
			return nil, nil, err
		}
		leido = append(leido, carga...)
		mensaje = append(mensaje, carga...)
		if len(mensaje) > maxClientHelloFrente {
			return nil, nil, errors.New("ClientHello demasiado grande")
		}
		if len(mensaje) >= 4 {
			esperado := 4 + (int(mensaje[1])<<16 | int(mensaje[2])<<8 | int(mensaje[3]))
			if esperado > maxClientHelloFrente {
				return nil, nil, errors.New("ClientHello demasiado grande")
			}
			if len(mensaje) >= esperado {
				return leido, alpnClientHelloFrente(mensaje[:esperado]), nil
			}
			// ClientHello partido en varios records: seguir.
		}
	}
}

// alpnClientHelloFrente extrae la extension ALPN (16) de un
// ClientHello ya reensamblado. Cualquier desajuste devuelve nil.
func alpnClientHelloFrente(mensaje []byte) []string {
	// Handshake: tipo 1, longitud 3. ClientHello: version 2,
	// aleatorio 32, sesion, cifrados, compresion, extensiones.
	if len(mensaje) < 4 || mensaje[0] != 1 {
		return nil
	}
	resto := mensaje[4:]
	avanzar := func(n int) bool {
		if len(resto) < n {
			return false
		}
		resto = resto[n:]
		return true
	}
	if !avanzar(2 + 32) {
		return nil
	}
	if len(resto) < 1 || !avanzar(1+int(resto[0])) {
		return nil
	}
	if len(resto) < 2 || !avanzar(2+int(binary.BigEndian.Uint16(resto[:2]))) {
		return nil
	}
	if len(resto) < 1 || !avanzar(1+int(resto[0])) {
		return nil
	}
	if len(resto) < 2 {
		return nil
	}
	extensiones := resto[2:]
	if int(binary.BigEndian.Uint16(resto[:2])) < len(extensiones) {
		extensiones = extensiones[:binary.BigEndian.Uint16(resto[:2])]
	}
	for len(extensiones) >= 4 {
		tipo := binary.BigEndian.Uint16(extensiones[:2])
		longitud := int(binary.BigEndian.Uint16(extensiones[2:4]))
		extensiones = extensiones[4:]
		if len(extensiones) < longitud {
			return nil
		}
		datos := extensiones[:longitud]
		extensiones = extensiones[longitud:]
		if tipo != 16 {
			continue
		}
		// ALPN: longitud de lista 2 y protocolos con longitud 1.
		if len(datos) < 2 {
			return nil
		}
		lista := datos[2:]
		if int(binary.BigEndian.Uint16(datos[:2])) < len(lista) {
			lista = lista[:binary.BigEndian.Uint16(datos[:2])]
		}
		var protocolos []string
		for len(lista) >= 1 {
			n := int(lista[0])
			lista = lista[1:]
			if len(lista) < n {
				return nil
			}
			protocolos = append(protocolos, string(lista[:n]))
			lista = lista[n:]
		}
		return protocolos
	}
	return nil
}

// ---------- Peticion HTTP/1.1 ----------

// leerPeticionHTTPFrente lee linea de peticion y cabeceras con
// tope total y devuelve las lineas tal cual (sin fin de linea)
// y la ruta exacta pedida, sin query.
func leerPeticionHTTPFrente(lector *bufio.Reader) (lineas []string, ruta string, ok bool) {
	total := 0
	primera, err := leerLineaFrente(lector, &total)
	if err != nil {
		return nil, "", false
	}
	partes := strings.Split(primera, " ")
	if len(partes) != 3 || !metodoValidoFrente(partes[0]) ||
		(partes[2] != "HTTP/1.1" && partes[2] != "HTTP/1.0") {
		return nil, "", false
	}
	ruta, ok = rutaPeticionFrente(partes[1])
	if !ok {
		return nil, "", false
	}
	lineas = append(lineas, primera)

	var longitudesContenido []string
	tieneTransferEncoding := false
	for {
		linea, err := leerLineaFrente(lector, &total)
		if err != nil {
			return nil, "", false
		}
		if linea == "" {
			break
		}
		nombre, valor, encontrada := strings.Cut(linea, ":")
		if !encontrada || !nombreCabeceraValidoFrente(nombre) ||
			!valorCabeceraValidoFrente(valor) {
			return nil, "", false
		}
		switch strings.ToLower(nombre) {
		case "content-length":
			longitudesContenido = append(longitudesContenido, strings.TrimSpace(valor))
		case "transfer-encoding":
			tieneTransferEncoding = true
		}
		lineas = append(lineas, linea)
	}
	// Contrabando de peticiones: longitudes contradictorias o
	// mezcladas con Transfer-Encoding no pasan al backend.
	if tieneTransferEncoding && len(longitudesContenido) > 0 {
		return nil, "", false
	}
	for _, otra := range longitudesContenido[min(1, len(longitudesContenido)):] {
		if otra != longitudesContenido[0] {
			return nil, "", false
		}
	}
	return lineas, ruta, true
}

// leerLineaFrente lee una linea sin asignar sin tope: si el
// total de cabeceras pasa del maximo, error.
func leerLineaFrente(lector *bufio.Reader, total *int) (string, error) {
	var linea []byte
	for {
		fragmento, err := lector.ReadSlice('\n')
		*total += len(fragmento)
		if *total > maxCabecerasFrente {
			return "", errors.New("cabeceras demasiado grandes")
		}
		linea = append(linea, fragmento...)
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil {
			return "", err
		}
		break
	}
	texto := strings.TrimSuffix(string(linea), "\n")
	texto = strings.TrimSuffix(texto, "\r")
	return texto, nil
}

func metodoValidoFrente(metodo string) bool {
	if metodo == "" || len(metodo) > 20 {
		return false
	}
	for _, c := range metodo {
		if !(c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

func nombreCabeceraValidoFrente(nombre string) bool {
	if nombre == "" {
		return false
	}
	for _, c := range nombre {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", c)) {
			return false
		}
	}
	return true
}

func valorCabeceraValidoFrente(valor string) bool {
	for i := 0; i < len(valor); i++ {
		if (valor[i] < 0x20 && valor[i] != '\t') || valor[i] == 0x7f {
			return false
		}
	}
	return true
}

// rutaPeticionFrente extrae la ruta de la forma origen
// (/ruta?query) o absoluta (http://host/ruta?query).
func rutaPeticionFrente(destino string) (string, bool) {
	if strings.HasPrefix(destino, "/") {
		ruta := destino
		if i := strings.IndexAny(ruta, "?#"); i >= 0 {
			ruta = ruta[:i]
		}
		if ruta == "" {
			ruta = "/"
		}
		return ruta, true
	}
	u, err := url.Parse(destino)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", false
	}
	if u.Path == "" {
		return "/", true
	}
	return u.Path, true
}

// reinyectarCabecerasFrente reconstruye la peticion tal cual,
// quitando cualquier X-Real-IP/X-Forwarded-For que trajera y
// poniendo la IP real. Host y el resto se conservan intactos.
func reinyectarCabecerasFrente(lineas []string, ip string) []byte {
	var b strings.Builder
	b.WriteString(lineas[0])
	b.WriteString("\r\n")
	for _, linea := range lineas[1:] {
		nombre, _, _ := strings.Cut(linea, ":")
		switch strings.ToLower(strings.TrimSpace(nombre)) {
		case "x-real-ip", "x-forwarded-for":
			continue
		}
		b.WriteString(linea)
		b.WriteString("\r\n")
	}
	b.WriteString("X-Real-IP: " + ip + "\r\n")
	b.WriteString("X-Forwarded-For: " + ip + "\r\n")
	b.WriteString("\r\n")
	return []byte(b.String())
}

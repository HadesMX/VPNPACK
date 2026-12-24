// CheckUser propio (Go, solo stdlib): consulta de vigencia de
// usuarios SSH para la app, sin contrasenas ni tokens.
//
// Contrato fijo con el cliente:
//   - HTTPS directo en el puerto 8443, sin Nginx. Certificado
//     autofirmado generado al arrancar (uno nuevo en cada
//     arranque); el cliente debe aceptarlo (equivalente a
//     curl -k). SNI y Host libres: se acepta cualquiera, el
//     servidor los ignora y siempre presenta el mismo
//     certificado.
//   - POST /checkUser con JSON {"username":"..."} o, como
//     alternativa, GET /checkUser?username=...
//   - Respuesta 200 JSON:
//     {"exists":bool,"username":"...","expiry":"YYYY-MM-DD"|null,
//     "days_remaining":int|null,"active":bool}
//     expiry null = sin fecha (no vence o no consta);
//     days_remaining es expiry menos hoy en dias (negativo si
//     ya vencio; 0 el dia del vencimiento, aun activo como en
//     el panel); active = existe y no ha vencido.
//   - Ruta o metodo distintos: 404 generico. Usuario invalido
//     (vacio, demasiado largo o con caracteres no permitidos):
//     400 generico. Exceso de peticiones desde una IP: 429
//     generico. Ningun error revela si el usuario existe.
//
// Fuente de datos: /etc/vpnpack/usuarios.db del panel, lineas
// "usuario:limite:vence" (vence YYYY-MM-DD), leido en cada
// peticion para ver altas/bajas sin reiniciar. Como respaldo,
// si el usuario no esta en la DB o su fecha no consta, se
// consulta "chage -l" (cuenta del sistema y su vencimiento).
// Nunca se leen ni se exponen contrasenas, hashes ni tokens.
//
// Limites: peticiones por IP y minuto, cuerpo POST acotado y
// timeouts de cabecera/lectura/escritura/inactividad. Registro
// solo con conteos cada minuto: nunca usuario, IP, SNI ni Host.
//
// Uso:
//
//	checkuser [--port 8443] [--listen 0.0.0.0]
//	          [--db /etc/vpnpack/usuarios.db]
//	          [--rate-per-minute 30]
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	rutaCheckUser   = "/checkUser"
	maxCuerpo       = 4096
	maxUsuario      = 32
	timeoutChage    = 3 * time.Second
	formatoFecha    = "2006-01-02"
	formatoChage    = "Jan 2, 2006"
	limiteMapaIPs   = 4096
	ventanaLimiteIP = time.Minute
)

type config struct {
	port          int
	listen        string
	dbPath        string
	ratePerMinute int
}

func configDefecto() config {
	return config{
		port:          8443,
		listen:        "",
		dbPath:        "/etc/vpnpack/usuarios.db",
		ratePerMinute: 30,
	}
}

// respuesta es el contrato JSON exacto. Los punteros permiten
// null en expiry/days_remaining.
type respuesta struct {
	Exists        bool    `json:"exists"`
	Username      string  `json:"username"`
	Expiry        *string `json:"expiry"`
	DaysRemaining *int    `json:"days_remaining"`
	Active        bool    `json:"active"`
}

type contadores struct {
	peticiones   atomic.Int64
	existen      atomic.Int64
	noExisten    atomic.Int64
	invalidas    atomic.Int64
	noEncontrado atomic.Int64
	limitadas    atomic.Int64
}

// limitadorIP es una ventana fija por IP de origen. No se usa
// X-Forwarded-For: el servidor escucha directo, sin proxy, y
// esa cabecera la podria falsificar el cliente.
type limitadorIP struct {
	mu       sync.Mutex
	limite   int
	ventana  time.Duration
	entradas map[string]*entradaIP
}

type entradaIP struct {
	inicio time.Time
	cuenta int
}

func nuevoLimitadorIP(limite int) *limitadorIP {
	return &limitadorIP{
		limite:   limite,
		ventana:  ventanaLimiteIP,
		entradas: make(map[string]*entradaIP),
	}
}

// permitir registra una peticion de ip en el instante ahora y
// dice si cabe en el limite de la ventana.
func (l *limitadorIP) permitir(ip string, ahora time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.entradas[ip]
	if !ok || ahora.Sub(e.inicio) >= l.ventana {
		if len(l.entradas) >= limiteMapaIPs {
			l.limpiar(ahora)
		}
		e = &entradaIP{inicio: ahora}
		l.entradas[ip] = e
	}
	e.cuenta++
	return e.cuenta <= l.limite
}

// limpiar borra ventanas ya vencidas; se llama con mu tomado.
func (l *limitadorIP) limpiar(ahora time.Time) {
	for ip, e := range l.entradas {
		if ahora.Sub(e.inicio) >= l.ventana {
			delete(l.entradas, ip)
		}
	}
}

type servidor struct {
	cfg       config
	limitador *limitadorIP
	ct        contadores
	// ahora y chage son sustituibles en las pruebas.
	ahora func() time.Time
	chage func(usuario string) (existe bool, vence *time.Time)
}

func nuevoServidor(cfg config) *servidor {
	return &servidor{
		cfg:       cfg,
		limitador: nuevoLimitadorIP(cfg.ratePerMinute),
		ahora:     time.Now,
		chage:     consultarChage,
	}
}

func registrar(formato string, args ...any) {
	fmt.Fprintf(os.Stderr, "checkuser: "+formato+"\n", args...)
}

// usuarioValido acota el nombre a lo que el panel/useradd
// acepta en la practica y evita que empiece por '-' (opcion
// para chage) o lleve caracteres de control/separadores.
func usuarioValido(u string) bool {
	if len(u) == 0 || len(u) > maxUsuario {
		return false
	}
	for i := 0; i < len(u); i++ {
		c := u[i]
		esLetra := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		esDigito := c >= '0' && c <= '9'
		if esLetra || esDigito || c == '_' {
			continue
		}
		if i > 0 && (c == '-' || c == '.') {
			continue
		}
		return false
	}
	return true
}

// buscarEnDB lee usuarios.db ("usuario:limite:vence" por linea)
// y devuelve si el usuario consta y su vencimiento si la fecha
// es valida. Un archivo ausente o ilegible cuenta como vacio:
// el respaldo es chage.
func buscarEnDB(ruta, usuario string) (existe bool, vence *time.Time) {
	datos, err := os.ReadFile(ruta)
	if err != nil {
		return false, nil
	}
	for _, linea := range strings.Split(string(datos), "\n") {
		linea = strings.TrimSpace(linea)
		if linea == "" {
			continue
		}
		campos := strings.Split(linea, ":")
		if len(campos) < 3 || campos[0] != usuario {
			continue
		}
		fecha := strings.TrimSpace(campos[2])
		if t, err := time.ParseInLocation(formatoFecha, fecha, time.Local); err == nil {
			return true, &t
		}
		return true, nil
	}
	return false, nil
}

// analizarChage extrae el vencimiento de la salida de
// "chage -l" en ingles (se fuerza LC_ALL=C al llamarlo):
// "Account expires : Jan 02, 2027" o "... : never".
func analizarChage(salida string) (vence *time.Time, ok bool) {
	for _, linea := range strings.Split(salida, "\n") {
		clave, valor, hay := strings.Cut(linea, ":")
		if !hay || strings.TrimSpace(clave) != "Account expires" {
			continue
		}
		valor = strings.TrimSpace(valor)
		if valor == "never" {
			return nil, true
		}
		t, err := time.ParseInLocation(formatoChage, valor, time.Local)
		if err != nil {
			return nil, false
		}
		return &t, true
	}
	return nil, false
}

// consultarChage es el respaldo: cuenta del sistema y su fecha
// de vencimiento segun chage. Solo se lee esa fecha; ninguna
// contrasena ni hash pasa por aqui.
func consultarChage(usuario string) (bool, *time.Time) {
	ctx, cancelar := context.WithTimeout(context.Background(), timeoutChage)
	defer cancelar()
	cmd := exec.CommandContext(ctx, "chage", "-l", usuario)
	cmd.Env = append(os.Environ(), "LC_ALL=C", "LANG=C")
	salida, err := cmd.Output()
	if err != nil {
		return false, nil
	}
	vence, ok := analizarChage(string(salida))
	if !ok {
		// chage respondio: la cuenta existe aunque la fecha
		// no se haya podido leer.
		return true, nil
	}
	return true, vence
}

// consultar resuelve un usuario ya validado: DB del panel
// primero y chage como respaldo (usuario ausente de la DB o
// sin fecha en ella).
func (srv *servidor) consultar(usuario string) respuesta {
	existe, vence := buscarEnDB(srv.cfg.dbPath, usuario)
	if !existe {
		existe, vence = srv.chage(usuario)
	} else if vence == nil {
		if _, venceChage := srv.chage(usuario); venceChage != nil {
			vence = venceChage
		}
	}
	resp := respuesta{Exists: existe, Username: usuario}
	if !existe {
		return resp
	}
	if vence == nil {
		resp.Active = true
		return resp
	}
	fecha := vence.Format(formatoFecha)
	resp.Expiry = &fecha
	// Dias de calendario: se comparan las fechas en UTC para
	// que un cambio de horario no reste ni sume un dia.
	hoy := srv.ahora().In(time.Local)
	hoyUTC := time.Date(hoy.Year(), hoy.Month(), hoy.Day(), 0, 0, 0, 0, time.UTC)
	venceUTC := time.Date(vence.Year(), vence.Month(), vence.Day(), 0, 0, 0, 0, time.UTC)
	dias := int(venceUTC.Sub(hoyUTC).Hours() / 24)
	resp.DaysRemaining = &dias
	resp.Active = dias >= 0
	return resp
}

func escribirJSON(w http.ResponseWriter, codigo int, valor any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(codigo)
	_ = json.NewEncoder(w).Encode(valor)
}

// errorGenerico no distingue la causa mas alla del codigo: no
// revela si el usuario existe ni que parte fallo.
func errorGenerico(w http.ResponseWriter, codigo int) {
	escribirJSON(w, codigo, map[string]string{"error": http.StatusText(codigo)})
}

func ipOrigen(r *http.Request) string {
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return ip
}

func (srv *servidor) atender(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != rutaCheckUser || (r.Method != http.MethodPost && r.Method != http.MethodGet) {
		srv.ct.noEncontrado.Add(1)
		errorGenerico(w, http.StatusNotFound)
		return
	}
	srv.ct.peticiones.Add(1)
	if !srv.limitador.permitir(ipOrigen(r), srv.ahora()) {
		srv.ct.limitadas.Add(1)
		errorGenerico(w, http.StatusTooManyRequests)
		return
	}

	usuario := ""
	if r.Method == http.MethodGet {
		usuario = r.URL.Query().Get("username")
	} else {
		var cuerpo struct {
			Username string `json:"username"`
		}
		dec := json.NewDecoder(io.LimitReader(r.Body, maxCuerpo))
		if err := dec.Decode(&cuerpo); err != nil {
			srv.ct.invalidas.Add(1)
			errorGenerico(w, http.StatusBadRequest)
			return
		}
		// Nada despues del objeto JSON.
		if dec.More() {
			srv.ct.invalidas.Add(1)
			errorGenerico(w, http.StatusBadRequest)
			return
		}
		usuario = cuerpo.Username
	}
	if !usuarioValido(usuario) {
		srv.ct.invalidas.Add(1)
		errorGenerico(w, http.StatusBadRequest)
		return
	}

	resp := srv.consultar(usuario)
	if resp.Exists {
		srv.ct.existen.Add(1)
	} else {
		srv.ct.noExisten.Add(1)
	}
	escribirJSON(w, http.StatusOK, resp)
}

// certificadoAutofirmado genera el certificado TLS al arrancar.
// SNI/Host libres: hay un solo certificado y Go lo presenta
// sea cual sea el SNI pedido; la identidad no se verifica
// (el cliente acepta el autofirmado, como curl -k).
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
		Subject:      pkix.Name{CommonName: "checkuser"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(5 * 365 * 24 * time.Hour),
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

// servidorHTTP arma el http.Server con TLS y timeouts cortos:
// cada peticion es una consulta breve, nada de streams largos.
func (srv *servidor) servidorHTTP() (*http.Server, error) {
	certificado, err := certificadoAutofirmado()
	if err != nil {
		return nil, err
	}
	return &http.Server{
		Handler:           http.HandlerFunc(srv.atender),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16384,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{certificado},
			MinVersion:   tls.VersionTLS12,
			NextProtos:   []string{"h2", "http/1.1"},
		},
	}, nil
}

func main() {
	cfg := configDefecto()
	flag.IntVar(&cfg.port, "port", cfg.port, "puerto HTTPS publico")
	flag.StringVar(&cfg.listen, "listen", cfg.listen, "direccion de escucha (vacio = todas)")
	flag.StringVar(&cfg.dbPath, "db", cfg.dbPath, "ruta de usuarios.db del panel")
	flag.IntVar(&cfg.ratePerMinute, "rate-per-minute", cfg.ratePerMinute, "peticiones por minuto e IP")
	flag.Parse()
	if cfg.port < 1 || cfg.port > 65535 || cfg.ratePerMinute < 1 || cfg.dbPath == "" {
		registrar("configuracion invalida")
		os.Exit(1)
	}

	srv := nuevoServidor(cfg)
	httpSrv, err := srv.servidorHTTP()
	if err != nil {
		registrar("no se pudo generar el certificado: %v", err)
		os.Exit(1)
	}
	direccion := net.JoinHostPort(cfg.listen, strconv.Itoa(cfg.port))
	escucha, err := net.Listen("tcp", direccion)
	if err != nil {
		registrar("no se pudo escuchar en %s: %v", direccion, err)
		os.Exit(1)
	}
	// Conteos cada minuto; sin usuario, IP, SNI ni Host.
	go func() {
		reloj := time.NewTicker(time.Minute)
		defer reloj.Stop()
		for range reloj.C {
			registrar("conteos peticiones=%d existen=%d no_existen=%d "+
				"invalidas=%d no_encontrado=%d limitadas=%d",
				srv.ct.peticiones.Load(), srv.ct.existen.Load(),
				srv.ct.noExisten.Load(), srv.ct.invalidas.Load(),
				srv.ct.noEncontrado.Load(), srv.ct.limitadas.Load())
		}
	}()
	registrar("CheckUser escuchando en %s (HTTPS, certificado autofirmado)", direccion)
	// ServeTLS con el certificado ya en TLSConfig.
	if err := httpSrv.ServeTLS(escucha, "", ""); err != nil {
		registrar("servidor detenido: %v", err)
		os.Exit(1)
	}
}

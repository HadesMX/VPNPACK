// Panel web completo de VPNPACK (codigo original, solo stdlib).
//
// HTTPS con certificado autofirmado generado en $CONF, login de
// administrador con hash PBKDF2-HMAC-SHA256 (nunca texto plano),
// sesion persistente (hash del token en webpanel.sessions, 600,
// sobrevive reinicios del servicio) con cookie
// HttpOnly/SameSite=Strict y CSRF en cada
// formulario. Reutiliza las bases y formatos del panel terminal
// (usuarios.db, v2ray.db, xless.db, wgws-peers.db y los .conf/
// .nginx de cada protocolo) sin duplicar formatos. La instalacion
// de protocolos llama de forma controlada al propio script:
//
//	vpnpack --accion <nombre> [arg]
//
// con respuestas validadas por stdin, en segundo plano y con el
// registro redactado (sin claves, tokens ni enlaces).
//
// Uso:
//
//	webpanel --conf /etc/vpnpack --port 8444
//	VPNPACK_WEB_PASS=... webpanel set-admin --conf /etc/vpnpack --user admin
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"html"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// ---------- Configuracion ----------

type config struct {
	Conf        string // /etc/vpnpack
	Base        string // /opt/vpnpack
	Addr        string
	Port        int
	PanelBin    string // /usr/local/bin/vpnpack (acciones controladas)
	XrayConf    string
	WGConfFile  string
	BannerTxt   string
	BannerConf  string
	NginxActivo string // sites-enabled de V2Ray
	LEDir       string // /etc/letsencrypt/live
	PublicIP    string // si viene, no se consulta fuera
	// runner ejecuta comandos con argumentos (nunca shell). En
	// pruebas se sustituye por uno falso.
	runner func(stdin string, name string, args ...string) (string, error)
}

func defaultConfig() *config {
	return &config{
		Conf:        "/etc/vpnpack",
		Base:        "/opt/vpnpack",
		Addr:        "0.0.0.0",
		Port:        8444,
		PanelBin:    "/usr/local/bin/vpnpack",
		XrayConf:    "/usr/local/etc/xray/config.json",
		WGConfFile:  "/etc/wireguard/wg-vpnpack.conf",
		BannerTxt:   "/etc/vpnpack/banner.txt",
		BannerConf:  "/etc/ssh/sshd_config.d/vpnpack.conf",
		NginxActivo: "/etc/nginx/sites-enabled/vpnpack-v2ray",
		LEDir:       "/etc/letsencrypt/live",
		runner:      execRunner,
	}
}

func execRunner(stdin string, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (c *config) run(name string, args ...string) (string, error) {
	return c.runner("", name, args...)
}
func (c *config) runStdin(stdin, name string, args ...string) (string, error) {
	return c.runner(stdin, name, args...)
}
func (c *config) path(nombre string) string { return filepath.Join(c.Conf, nombre) }

// ---------- Utilidades de archivo ----------

var muGlobal sync.Mutex // serializa mutaciones del panel web

func leerArchivo(ruta string) string {
	b, err := os.ReadFile(ruta)
	if err != nil {
		return ""
	}
	return string(b)
}

// campos lee la primera linea de un .conf/.nginx separada por espacios.
func campos(ruta string) []string {
	linea := strings.TrimSpace(strings.SplitN(leerArchivo(ruta), "\n", 2)[0])
	if linea == "" {
		return nil
	}
	return strings.Fields(linea)
}

func campo(cs []string, i int, defecto string) string {
	if i < len(cs) && cs[i] != "" {
		return cs[i]
	}
	return defecto
}

func escribirAtomico(ruta, contenido string, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(ruta), 0o755); err != nil {
		return err
	}
	tmp := ruta + ".tmp-web.json"
	if err := os.WriteFile(tmp, []byte(contenido), perm); err != nil {
		return err
	}
	if err := os.Chmod(tmp, perm); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, ruta)
}

// lineasDB devuelve las lineas no vacias de una base nombre:...
func lineasDB(ruta string) []string {
	var out []string
	for _, l := range strings.Split(leerArchivo(ruta), "\n") {
		if strings.TrimSpace(l) != "" {
			out = append(out, strings.TrimRight(l, "\r"))
		}
	}
	return out
}

// dbGuardar reemplaza o agrega la linea de un nombre (mismo formato
// que db_guardar/v2ray_guardar/xless_guardar/wgws_guardar del script).
func dbGuardar(ruta, nombre, linea string) error {
	var out []string
	for _, l := range lineasDB(ruta) {
		if !strings.HasPrefix(l, nombre+":") {
			out = append(out, l)
		}
	}
	out = append(out, linea)
	return escribirAtomico(ruta, strings.Join(out, "\n")+"\n", 0o600)
}

func dbBorrar(ruta, nombre string) (bool, error) {
	var out []string
	habia := false
	for _, l := range lineasDB(ruta) {
		if strings.HasPrefix(l, nombre+":") {
			habia = true
			continue
		}
		out = append(out, l)
	}
	contenido := ""
	if len(out) > 0 {
		contenido = strings.Join(out, "\n") + "\n"
	}
	return habia, escribirAtomico(ruta, contenido, 0o600)
}

func dbBuscar(ruta, nombre string) []string {
	for _, l := range lineasDB(ruta) {
		if strings.HasPrefix(l, nombre+":") {
			return strings.Split(l, ":")
		}
	}
	return nil
}

func hoy() string { return time.Now().Format("2006-01-02") }

func venceEn(dias int) string {
	return time.Now().AddDate(0, 0, dias).Format("2006-01-02")
}

// extender suma dias desde el vencimiento si sigue vigente, si no
// desde hoy (igual que los renovar del script).
func extender(vence string, dias int) string {
	base := time.Now()
	if t, err := time.Parse("2006-01-02", vence); err == nil && t.After(base) {
		base = t
	}
	return base.AddDate(0, 0, dias).Format("2006-01-02")
}

func vigente(vence string) bool { return vence >= hoy() }

func nuevoUUID() string {
	var b [16]byte
	rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func tokenAleatorio(bytesN int) string {
	b := make([]byte, bytesN)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// ---------- Validacion ----------

var (
	reNombre     = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,32}$`)
	reUsuarioSSH = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	reRuta       = regexp.MustCompile(`^/[A-Za-z0-9_./-]{0,63}$`)
	reDominio    = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$`)
	reClaveHy    = regexp.MustCompile(`^[A-Za-z0-9._~-]{4,64}$`)
	reCorreo     = regexp.MustCompile(`^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$`)
	rePuertos    = regexp.MustCompile(`^[0-9]{1,5}(,[0-9]{1,5}){0,3}$`)
)

var usuariosSistema = map[string]bool{
	"root": true, "daemon": true, "bin": true, "sys": true, "sync": true,
	"games": true, "man": true, "lp": true, "mail": true, "news": true,
	"uucp": true, "proxy": true, "www-data": true, "backup": true,
	"list": true, "irc": true, "gnats": true, "nobody": true,
	"systemd-network": true, "systemd-resolve": true, "sshd": true,
	"ubuntu": true, "messagebus": true, "pollinate": true, "_apt": true,
}

func diasValidos(s string, defecto int) (int, error) {
	if strings.TrimSpace(s) == "" {
		return defecto, nil
	}
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 1 || n > 3650 {
		return 0, errors.New("dias invalidos (1 a 3650)")
	}
	return n, nil
}

func puertoValido(s string) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 1 || n > 65535 {
		return 0, errors.New("puerto invalido")
	}
	return n, nil
}

func claveValida(s string) error {
	if len(s) < 4 || len(s) > 128 || strings.ContainsAny(s, ":\n\r") {
		return errors.New("contrasena invalida (minimo 4, sin dos puntos)")
	}
	return nil
}

// ---------- Admin: hash PBKDF2-HMAC-SHA256 ----------

const pbkdf2Iter = 210000

func pbkdf2(clave, sal []byte, iter, largo int) []byte {
	var dk []byte
	for bloque := 1; len(dk) < largo; bloque++ {
		mac := hmac.New(sha256.New, clave)
		mac.Write(sal)
		mac.Write([]byte{byte(bloque >> 24), byte(bloque >> 16), byte(bloque >> 8), byte(bloque)})
		u := mac.Sum(nil)
		t := make([]byte, len(u))
		copy(t, u)
		for i := 1; i < iter; i++ {
			mac = hmac.New(sha256.New, clave)
			mac.Write(u)
			u = mac.Sum(nil)
			for j := range t {
				t[j] ^= u[j]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:largo]
}

// Formato webpanel.admin: usuario:sal_b64:hash_b64:iteraciones (600)
func guardarAdmin(conf, usuario, clave string) error {
	if !reNombre.MatchString(usuario) {
		return errors.New("usuario invalido (letras, numeros, _ . -)")
	}
	if len(clave) < 8 || strings.ContainsAny(clave, "\n\r") {
		return errors.New("la clave debe tener minimo 8 caracteres")
	}
	sal := make([]byte, 16)
	rand.Read(sal)
	hash := pbkdf2([]byte(clave), sal, pbkdf2Iter, 32)
	linea := fmt.Sprintf("%s:%s:%s:%d\n", usuario,
		base64.StdEncoding.EncodeToString(sal),
		base64.StdEncoding.EncodeToString(hash), pbkdf2Iter)
	if err := escribirAtomico(filepath.Join(conf, "webpanel.admin"), linea, 0o600); err != nil {
		return err
	}
	// Cambiar la clave corta las sesiones abiertas.
	os.Remove(filepath.Join(conf, "webpanel.sessions"))
	return nil
}

func verificarAdmin(conf, usuario, clave string) bool {
	partes := strings.Split(strings.TrimSpace(leerArchivo(filepath.Join(conf, "webpanel.admin"))), ":")
	if len(partes) != 4 {
		// Verificacion dummy para no filtrar por tiempo si no hay admin.
		pbkdf2([]byte(clave), make([]byte, 16), pbkdf2Iter, 32)
		return false
	}
	sal, err1 := base64.StdEncoding.DecodeString(partes[1])
	esperado, err2 := base64.StdEncoding.DecodeString(partes[2])
	iter, err3 := strconv.Atoi(partes[3])
	if err1 != nil || err2 != nil || err3 != nil || iter < 1000 {
		return false
	}
	calculado := pbkdf2([]byte(clave), sal, iter, len(esperado))
	okUser := subtle.ConstantTimeCompare([]byte(usuario), []byte(partes[0])) == 1
	okHash := subtle.ConstantTimeCompare(calculado, esperado) == 1
	return okUser && okHash
}

func adminUsuario(conf string) string {
	partes := strings.Split(strings.TrimSpace(leerArchivo(filepath.Join(conf, "webpanel.admin"))), ":")
	if len(partes) == 4 {
		return partes[0]
	}
	return ""
}

// ---------- Certificado autofirmado ----------

func asegurarCertificado(conf string) (string, string, error) {
	crt := filepath.Join(conf, "webpanel.crt")
	key := filepath.Join(conf, "webpanel.key")
	if _, err := tls.LoadX509KeyPair(crt, key); err == nil {
		return crt, key, nil
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	plantilla := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "VPNPACK Panel Web"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(10, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	if ifaces, err := net.InterfaceAddrs(); err == nil {
		for _, a := range ifaces {
			if ipnet, ok := a.(*net.IPNet); ok && !ipnet.IP.IsLoopback() {
				plantilla.IPAddresses = append(plantilla.IPAddresses, ipnet.IP)
			}
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, plantilla, plantilla, &priv.PublicKey, priv)
	if err != nil {
		return "", "", err
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return "", "", err
	}
	crtPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := escribirAtomico(crt, string(crtPEM), 0o644); err != nil {
		return "", "", err
	}
	if err := escribirAtomico(key, string(keyPEM), 0o600); err != nil {
		return "", "", err
	}
	return crt, key, nil
}

// certificadoGenerico crea un autofirmado RSA para Hysteria2 si falta
// (mismo papel que hysteria_certificados con openssl en el script).
func certificadoGenerico(crt, key, san string) error {
	if _, err := os.Stat(crt); err == nil {
		if _, err := os.Stat(key); err == nil {
			return nil
		}
	}
	// Reutiliza el generador ECDSA: Xray acepta ECDSA en TLS.
	dir := filepath.Dir(crt)
	tmpConf := dir
	_ = tmpConf
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	plantilla := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: san},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(10, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{san},
	}
	der, err := x509.CreateCertificate(rand.Reader, plantilla, plantilla, &priv.PublicKey, priv)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return err
	}
	if err := escribirAtomico(crt, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), 0o644); err != nil {
		return err
	}
	return escribirAtomico(key, string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})), 0o600)
}

func pinCertificado(ruta string) string {
	bloque, _ := pem.Decode([]byte(leerArchivo(ruta)))
	if bloque == nil {
		return ""
	}
	suma := sha256.Sum256(bloque.Bytes)
	return hex.EncodeToString(suma[:])
}

// ---------- Servidor, sesiones, CSRF, limite de login ----------

type sesion struct {
	usuario string
	csrf    string
	expira  time.Time
}

type intento struct {
	fallos int
	hasta  time.Time
}

type trabajo struct {
	ID     string
	Accion string
	Estado string // corriendo | listo | error
	Salida string
	Inicio time.Time
	Fin    time.Time
}

type servidor struct {
	cfg       *config
	mu        sync.Mutex
	sesiones  map[string]*sesion
	intentos  map[string]*intento
	trabajos  map[string]*trabajo
	jobActivo bool
	ipCache   string
	ipCacheEn time.Time
}

func nuevoServidor(cfg *config) *servidor {
	s := &servidor{cfg: cfg, sesiones: map[string]*sesion{},
		intentos: map[string]*intento{}, trabajos: map[string]*trabajo{}}
	s.cargarSesiones()
	return s
}

// Sesiones persistentes: en disco solo el hash SHA-256 del token
// de la cookie (nunca el token), usuario, CSRF y vencimiento.
// Archivo 600 en conf; sobrevive reinicios por actualizacion.
func hashTokenSesion(token string) string {
	suma := sha256.Sum256([]byte(token))
	return hex.EncodeToString(suma[:])
}

func (s *servidor) sesionesRuta() string { return s.cfg.path("webpanel.sessions") }

func (s *servidor) cargarSesiones() {
	ahora := time.Now()
	cambio := false
	for _, linea := range lineasDB(s.sesionesRuta()) {
		partes := strings.Split(linea, ":")
		if len(partes) != 4 {
			cambio = true
			continue
		}
		unix, err := strconv.ParseInt(partes[3], 10, 64)
		if err != nil || len(partes[0]) != 64 || partes[1] == "" || partes[2] == "" {
			cambio = true
			continue
		}
		expira := time.Unix(unix, 0)
		if ahora.After(expira) {
			cambio = true
			continue
		}
		s.sesiones[partes[0]] = &sesion{usuario: partes[1], csrf: partes[2], expira: expira}
	}
	if cambio {
		s.mu.Lock()
		s.guardarSesionesLocked()
		s.mu.Unlock()
	}
}

// guardarSesionesLocked escribe el archivo; el llamador tiene s.mu.
func (s *servidor) guardarSesionesLocked() {
	ahora := time.Now()
	var lineas []string
	for hash, ses := range s.sesiones {
		if ahora.After(ses.expira) {
			delete(s.sesiones, hash)
			continue
		}
		lineas = append(lineas, fmt.Sprintf("%s:%s:%s:%d", hash, ses.usuario, ses.csrf, ses.expira.Unix()))
	}
	sort.Strings(lineas)
	contenido := ""
	if len(lineas) > 0 {
		contenido = strings.Join(lineas, "\n") + "\n"
	}
	if err := escribirAtomico(s.sesionesRuta(), contenido, 0o600); err != nil {
		log.Printf("no se pudieron guardar las sesiones: %v", err)
	}
}

func (s *servidor) crearSesion(usuario string) (string, *sesion) {
	token := tokenAleatorio(32)
	ses := &sesion{usuario: usuario, csrf: tokenAleatorio(24),
		expira: time.Now().Add(12 * time.Hour)}
	s.mu.Lock()
	s.sesiones[hashTokenSesion(token)] = ses
	s.guardarSesionesLocked()
	s.mu.Unlock()
	return token, ses
}

func (s *servidor) borrarSesion(token string) {
	s.mu.Lock()
	delete(s.sesiones, hashTokenSesion(token))
	s.guardarSesionesLocked()
	s.mu.Unlock()
}

func (s *servidor) ipPublica() string {
	if s.cfg.PublicIP != "" {
		return s.cfg.PublicIP
	}
	s.mu.Lock()
	if s.ipCache != "" && time.Since(s.ipCacheEn) < 10*time.Minute {
		ip := s.ipCache
		s.mu.Unlock()
		return ip
	}
	s.mu.Unlock()
	ip := ""
	if out, err := s.cfg.run("curl", "-4", "-s", "--max-time", "3", "https://ifconfig.me"); err == nil {
		ip = strings.TrimSpace(out)
	}
	if net.ParseIP(ip) == nil {
		if out, err := s.cfg.run("hostname", "-I"); err == nil {
			if f := strings.Fields(out); len(f) > 0 {
				ip = f[0]
			}
		}
	}
	if ip == "" {
		ip = "127.0.0.1"
	}
	s.mu.Lock()
	s.ipCache, s.ipCacheEn = ip, time.Now()
	s.mu.Unlock()
	return ip
}

func (s *servidor) sesionDe(r *http.Request) *sesion {
	c, err := r.Cookie("vpnpack_web")
	if err != nil || c.Value == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	hash := hashTokenSesion(c.Value)
	ses := s.sesiones[hash]
	if ses == nil {
		return nil
	}
	if time.Now().After(ses.expira) {
		delete(s.sesiones, hash)
		s.guardarSesionesLocked()
		return nil
	}
	return ses
}

// auth exige sesion; en POST tambien CSRF. Devuelve la sesion o nil
// (ya respondio redireccion/error).
func (s *servidor) auth(w http.ResponseWriter, r *http.Request) *sesion {
	ses := s.sesionDe(r)
	if ses == nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return nil
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "formulario invalido", http.StatusBadRequest)
			return nil
		}
		if subtle.ConstantTimeCompare([]byte(r.FormValue("csrf")), []byte(ses.csrf)) != 1 {
			http.Error(w, "CSRF invalido, recarga la pagina", http.StatusForbidden)
			return nil
		}
	}
	return ses
}

func ipCliente(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (s *servidor) loginBloqueado(ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	it := s.intentos[ip]
	return it != nil && it.fallos >= 5 && time.Now().Before(it.hasta)
}

func (s *servidor) loginFallo(ip string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	it := s.intentos[ip]
	if it == nil || time.Since(it.hasta) > 10*time.Minute {
		it = &intento{}
		s.intentos[ip] = it
	}
	it.fallos++
	it.hasta = time.Now().Add(5 * time.Minute)
}

func (s *servidor) loginOK(ip string) {
	s.mu.Lock()
	delete(s.intentos, ip)
	s.mu.Unlock()
}

// ---------- Render HTML (oscuro tipo X CLOUD, responsive) ----------

func esc(s string) string { return html.EscapeString(s) }

const cssPanel = `
*{box-sizing:border-box}body{margin:0;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;
background:linear-gradient(160deg,#04122e,#0a2a5e 45%,#03101f);color:#eaf2ff;min-height:100vh}
header{display:flex;align-items:center;gap:10px;padding:14px 16px;flex-wrap:wrap}
.logo{font-weight:800;letter-spacing:2px;font-size:20px}.logo span{color:#38e1ff}
nav{display:flex;gap:8px;flex-wrap:wrap;padding:0 16px 12px}
nav a{color:#cfe6ff;text-decoration:none;background:rgba(56,225,255,.12);
border:1px solid rgba(56,225,255,.45);padding:8px 14px;border-radius:999px;font-size:14px}
nav a.activo{background:#0e5aa8;color:#fff}
main{padding:0 16px 32px;max-width:980px;margin:auto}
.card{background:rgba(6,24,54,.82);border:1px solid rgba(56,225,255,.35);
border-radius:18px;padding:16px;margin:14px 0;box-shadow:0 8px 30px rgba(0,0,0,.45)}
h2{margin:4px 0 12px;font-size:18px}h3{margin:14px 0 8px;font-size:15px;color:#9fd8ff}
table{width:100%;border-collapse:collapse;font-size:14px}
th,td{padding:8px 6px;border-bottom:1px solid rgba(255,255,255,.12);text-align:left;vertical-align:top}
.on{color:#3dff8e;font-weight:700}.off{color:#ff6b6b;font-weight:700}
input,select,textarea{background:#04122e;color:#eaf2ff;border:1px solid rgba(56,225,255,.5);
border-radius:10px;padding:9px;width:100%;margin:4px 0 10px}
label{font-size:13px;color:#9fd8ff}
button,.btn{background:linear-gradient(90deg,#0e5aa8,#00b4d8);color:#fff;border:0;
padding:10px 16px;border-radius:999px;font-weight:700;cursor:pointer;text-decoration:none;display:inline-block}
button.peligro{background:linear-gradient(90deg,#8e1e1e,#d64545)}
button.suave{background:rgba(56,225,255,.15);border:1px solid rgba(56,225,255,.5)}
.fila{display:flex;gap:10px;flex-wrap:wrap}.fila>div{flex:1;min-width:140px}
form.inline{display:inline}form.inline button{padding:6px 12px;font-size:13px}
.ok{background:rgba(61,255,142,.15);border:1px solid #3dff8e;padding:10px 14px;border-radius:12px;margin:12px 0}
.err{background:rgba(255,107,107,.15);border:1px solid #ff6b6b;padding:10px 14px;border-radius:12px;margin:12px 0}
.aviso{background:rgba(255,209,102,.13);border:1px solid #ffd166;padding:10px 14px;border-radius:12px;margin:12px 0}
pre{background:#020b1c;padding:12px;border-radius:12px;overflow:auto;font-size:12px;white-space:pre-wrap;word-break:break-all}
.barra{height:10px;background:rgba(255,255,255,.12);border-radius:99px;overflow:hidden}
.barra i{display:block;height:100%;background:linear-gradient(90deg,#00b4d8,#3dff8e)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.stat{background:rgba(56,225,255,.08);border-radius:14px;padding:12px}
.stat b{font-size:20px;display:block}.muted{color:#8fb6dd;font-size:13px}
@media(max-width:640px){table{font-size:12px}th,td{padding:6px 3px}}
`

var mensajes = map[string]string{
	"ok":          "Listo.",
	"creado":      "Creado.",
	"borrado":     "Borrado.",
	"actualizado": "Actualizado.",
	"renovado":    "Renovado.",
	"limpio":      "Vencidos eliminados.",
	"trabajo":     "Accion en curso en segundo plano; revisa su registro.",
	"token":       "Token/clave rotado. El anterior ya no sirve.",
	"banner":      "Banner guardado y SSH recargado.",
	"puerto":      "Puerto abierto en el firewall (ufw).",
	"sin-xray":    "Guardado. Xray no esta instalado todavia: la config se aplicara al instalarlo.",
	"error":       "No se pudo completar la accion.",
}

func (s *servidor) pagina(w http.ResponseWriter, r *http.Request, ses *sesion, titulo, activo, cuerpo string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	var b strings.Builder
	b.WriteString("<!DOCTYPE html><html lang=\"es\"><head><meta charset=\"utf-8\">" +
		"<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">" +
		"<title>" + esc(titulo) + " · VPNPACK</title><style>" + cssPanel + "</style></head><body>")
	b.WriteString("<header><div class=\"logo\">VPN<span>PACK</span></div>" +
		"<span class=\"muted\">Panel web</span>")
	if ses != nil {
		b.WriteString("<span class=\"muted\">" + esc(ses.usuario) + "</span>" +
			"<form class=\"inline\" method=\"post\" action=\"/logout\">" + csrfCampo(ses) +
			"<button class=\"suave\">Salir</button></form>")
	}
	b.WriteString("</header>")
	if ses != nil {
		enlaces := [][2]string{{"/", "Estado"}, {"/ssh", "Usuarios SSH"},
			{"/v2ray", "V2Ray"}, {"/xless", "XLESS"}, {"/wg", "WireGuard WS"},
			{"/protocolos", "Protocolos"}, {"/herramientas", "Herramientas"}}
		b.WriteString("<nav>")
		for _, e := range enlaces {
			clase := ""
			if e[0] == activo {
				clase = " class=\"activo\""
			}
			b.WriteString("<a href=\"" + e[0] + "\"" + clase + ">" + e[1] + "</a>")
		}
		b.WriteString("</nav>")
	}
	b.WriteString("<main>")
	if m := r.URL.Query().Get("ok"); m != "" {
		if txt, ok := mensajes[m]; ok {
			b.WriteString("<div class=\"ok\">" + esc(txt) + "</div>")
		}
	}
	if m := r.URL.Query().Get("err"); m != "" {
		b.WriteString("<div class=\"err\">" + esc(m) + "</div>")
	}
	b.WriteString(cuerpo)
	b.WriteString("</main><script>function copiar(id){var e=document.getElementById(id);" +
		"e.select();document.execCommand('copy');}</script></body></html>")
	io.WriteString(w, b.String())
}

func csrfCampo(ses *sesion) string {
	return "<input type=\"hidden\" name=\"csrf\" value=\"" + esc(ses.csrf) + "\">"
}

func redir(w http.ResponseWriter, r *http.Request, ruta, ok string) {
	http.Redirect(w, r, ruta+"?ok="+url.QueryEscape(ok), http.StatusSeeOther)
}

func redirErr(w http.ResponseWriter, r *http.Request, ruta string, err error) {
	msg := err.Error()
	if len(msg) > 200 {
		msg = msg[:200]
	}
	http.Redirect(w, r, ruta+"?err="+url.QueryEscape(msg), http.StatusSeeOther)
}

// tokenVisibleHTML muestra el token/clave tal cual (la pagina ya
// exige login) con boton de copiar, sin tener que destaparlo.
func tokenVisibleHTML(valor string) string {
	if valor == "" {
		return "<span class=\"muted\">sin generar todavia (instala el protocolo)</span>"
	}
	id := "tok" + tokenAleatorio(4)
	return "<input id=\"" + id + "\" readonly value=\"" + esc(valor) +
		"\" style=\"width:auto;min-width:240px\"> " +
		"<button class=\"suave\" type=\"button\" onclick=\"copiar('" + id + "')\">Copiar</button>"
}

// leerSecreto lee un token/clave guardado ("" si no existe).
func (s *servidor) leerSecreto(archivo string) string {
	return strings.TrimSpace(leerArchivo(s.cfg.path(archivo)))
}

var rePinSHA256 = regexp.MustCompile(`[0-9a-fA-F]{64}`)

// frentePin pide el pin del certificado del frente 443 al propio
// binario (/opt/vpnpack/frente pin). Solo se acepta un SHA-256 hex
// de 64 caracteres: cualquier otra cosa que imprima el binario no
// llega a la pagina. "" si el frente no esta instalado todavia.
// El pin no es un secreto: es lo que se pega en V2Ray/Xray
// (pinnedPeerCertSha256) para verificar el certificado autofirmado
// con SNI libre.
func (s *servidor) frentePin() string {
	salida, err := s.cfg.run(filepath.Join(s.cfg.Base, "frente"),
		"pin", "--conf", s.cfg.Conf, "--le-dir", s.cfg.LEDir)
	if err != nil {
		return ""
	}
	return strings.ToLower(rePinSHA256.FindString(salida))
}

// frenteActivo: frente.conf es "443 1|0" (puerto y activo).
func (s *servidor) frenteActivo() bool {
	return campo(campos(s.cfg.path("frente.conf")), 1, "0") == "1"
}

// pinVisibleHTML muestra el pin completo con copiar (64 hex no
// caben en el ancho del token normal).
func pinVisibleHTML(pin string) string {
	if pin == "" {
		return "<span class=\"muted\">sin generar todavia (instala el Frente 443)</span>"
	}
	id := "pin" + tokenAleatorio(4)
	return "<input id=\"" + id + "\" readonly value=\"" + esc(pin) +
		"\" style=\"width:min(560px,100%)\"> " +
		"<button class=\"suave\" type=\"button\" onclick=\"copiar('" + id + "')\">Copiar</button>"
}

// ---------- Estado del servidor ----------

func (s *servidor) servicioActivo(unidad string) bool {
	_, err := s.cfg.run("systemctl", "is-active", "--quiet", unidad)
	return err == nil
}

type servicio struct {
	Nombre string
	Unidad string
	Puerto string
	Token  string // token/clave visible tras login, o "sin token..."
	Activo bool
}

func (s *servidor) servicios() []servicio {
	c := s.cfg
	ssl := campos(c.path("ssl.nginx"))
	ws := campos(c.path("ws.nginx"))
	meek := campos(c.path("meektls.nginx"))
	xh2 := campos(c.path("xh2.nginx"))
	xless := campos(c.path("xless.nginx"))
	wg := campos(c.path("wgws.nginx"))
	tcp := campos(c.path("tcp.conf"))
	udp := campos(c.path("udp.conf"))
	v2 := campos(c.path("v2ray.nginx"))
	hy := campos(c.path("v2ray.hysteria"))
	cu := campos(c.path("checkuser.conf"))
	web := campos(c.path("webpanel.conf"))
	frente := campos(c.path("frente.conf"))
	salamander := campo(hy, 2, "-")
	if salamander == "-" {
		salamander = "sin token (clave por usuario)"
	}
	lista := []servicio{
		{"OpenSSH", "ssh", "22", "sin token (usuario y contrasena SSH)", false},
		{"Frente 443", "vpnpack-frente", campo(frente, 0, "443"), "sin token (SNI/Host libres; pin en Protocolos)", false},
		{"SSL+Nginx", "stunnel4", campo(ssl, 0, "443"), "sin token (usuario y contrasena SSH)", false},
		{"WebSocket", "vpnpack-ws", s.puertoPublico(ws), s.leerSecreto("ws.token"), false},
		{"V2Ray/Xray", "xray", campo(v2, 0, "80"), "sin token (UUID/clave por usuario)", false},
		{"Hysteria2", "xray", campo(hy, 0, "443") + "/udp", salamander, false},
		{"MEEKTLS", "vpnpack-meektls", s.puertoPublico(meek), s.leerSecreto("meek.token"), false},
		{"XH2", "vpnpack-h2", s.puertoPublico(xh2), s.leerSecreto("h2.token"), false},
		{"XLESS", "vpnpack-xless", s.puertoPublico(xless), "sin token (UUID por usuario)", false},
		{"WireGuard WS", "vpnpack-wgws", s.puertoPublico(wg), s.leerSecreto("wgws.token"), false},
		{"XTCP", "vpnpack-tcp", campo(tcp, 0, "8080,90"), s.leerSecreto("tcp.pass"), false},
		{"XUDP", "vpnpack-udp", campo(udp, 0, "443") + "/udp", s.leerSecreto("udp.pass"), false},
		{"XDNS", "vpnpack-dns", "53/udp", s.leerSecreto("dns.pass"), false},
		{"CheckUser", "vpnpack-checkuser", campo(cu, 0, "8443"), "sin token", false},
		{"Panel web", "vpnpack-web", campo(web, 0, strconv.Itoa(c.Port)), "sin token (clave admin)", false},
		{"Fail2ban", "fail2ban", "—", "sin token", false},
	}
	// Hysteria2 solo cuenta ON si su config lo activa.
	hyActivo := campo(hy, 1, "0") == "1"
	for i := range lista {
		lista[i].Activo = s.servicioActivo(lista[i].Unidad)
		if lista[i].Nombre == "Hysteria2" {
			lista[i].Activo = lista[i].Activo && hyActivo
		}
		if lista[i].Nombre == "Frente 443" {
			lista[i].Activo = lista[i].Activo && s.frenteActivo()
		}
		if lista[i].Nombre == "OpenSSH" && !lista[i].Activo {
			lista[i].Activo = s.servicioActivo("sshd")
		}
	}
	return lista
}

// puertoPublico aproxima el puerto publico de una ruta tras Nginx:
// sitio propio si lo hay; si no, el de V2Ray; si no, 443.
func (s *servidor) puertoPublico(conf []string) string {
	propio := campo(conf, 3, "0")
	if propio != "0" && propio != "" {
		return propio
	}
	if _, err := os.Stat(s.cfg.NginxActivo); err == nil {
		if vp := campo(campos(s.cfg.path("v2ray.nginx")), 0, ""); vp != "" {
			return vp
		}
	}
	// Sitio TLS propio compartido de MEEKTLS/XH2.
	for _, f := range []string{"meektls.nginx", "xh2.nginx"} {
		cs := campos(s.cfg.path(f))
		if campo(cs, 2, "0") == "1" && campo(cs, 3, "0") != "0" {
			return cs[3]
		}
	}
	return "443"
}

func recursos() (ramPct, discoPct, cpuPct int, ramTxt, discoTxt, cpuTxt, uptime string) {
	// RAM desde /proc/meminfo
	var total, disp float64
	for _, l := range strings.Split(leerArchivo("/proc/meminfo"), "\n") {
		f := strings.Fields(l)
		if len(f) >= 2 && f[0] == "MemTotal:" {
			total, _ = strconv.ParseFloat(f[1], 64)
		}
		if len(f) >= 2 && f[0] == "MemAvailable:" {
			disp, _ = strconv.ParseFloat(f[1], 64)
		}
	}
	if total > 0 {
		ramPct = int((total - disp) * 100 / total)
		ramTxt = fmt.Sprintf("%.0f/%.0f MB", (total-disp)/1024, total/1024)
	}
	// Disco /
	var st syscall.Statfs_t
	if err := syscall.Statfs("/", &st); err == nil && st.Blocks > 0 {
		usado := st.Blocks - st.Bfree
		discoPct = int(usado * 100 / st.Blocks)
		discoTxt = fmt.Sprintf("%.1f/%.1f GB",
			float64(usado*uint64(st.Bsize))/1e9, float64(st.Blocks*uint64(st.Bsize))/1e9)
	}
	// CPU por carga
	carga := strings.Fields(leerArchivo("/proc/loadavg"))
	nucleos := 1
	if n := strings.Count(leerArchivo("/proc/cpuinfo"), "processor"); n > 0 {
		nucleos = n
	}
	if len(carga) > 0 {
		c, _ := strconv.ParseFloat(carga[0], 64)
		cpuPct = int(c * 100 / float64(nucleos))
		if cpuPct > 100 {
			cpuPct = 100
		}
		cpuTxt = fmt.Sprintf("carga %s · %d nucleos", carga[0], nucleos)
	}
	// Uptime
	if f := strings.Fields(leerArchivo("/proc/uptime")); len(f) > 0 {
		seg, _ := strconv.ParseFloat(f[0], 64)
		d := time.Duration(seg) * time.Second
		uptime = fmt.Sprintf("%dd %dh %dm", int(d.Hours())/24, int(d.Hours())%24, int(d.Minutes())%60)
	}
	return
}

func (s *servidor) hDashboard(w http.ResponseWriter, r *http.Request) {
	ses := s.auth(w, r)
	if ses == nil {
		return
	}
	ramPct, discoPct, cpuPct, ramTxt, discoTxt, cpuTxt, uptime := recursos()
	var b strings.Builder
	b.WriteString("<div class=\"card\"><h2>Estado del servidor</h2><div class=\"grid\">")
	stat := func(nombre string, pct int, txt string) {
		b.WriteString("<div class=\"stat\"><span class=\"muted\">" + nombre + "</span><b>" +
			strconv.Itoa(pct) + "%</b><div class=\"barra\"><i style=\"width:" + strconv.Itoa(pct) +
			"%\"></i></div><span class=\"muted\">" + esc(txt) + "</span></div>")
	}
	stat("RAM", ramPct, ramTxt)
	stat("DISCO", discoPct, discoTxt)
	stat("CPU", cpuPct, cpuTxt)
	b.WriteString("<div class=\"stat\"><span class=\"muted\">Activo</span><b>" + esc(uptime) +
		"</b><span class=\"muted\">IP " + esc(s.ipPublica()) + "</span></div>")
	b.WriteString("</div></div><div class=\"card\"><h2>Servicios</h2><table>" +
		"<tr><th>Servicio</th><th>Estado</th><th>Puerto</th><th>Token/clave</th></tr>")
	for _, sv := range s.servicios() {
		estado := "<span class=\"off\">● OFF</span>"
		if sv.Activo {
			estado = "<span class=\"on\">● ON</span>"
		}
		token := tokenVisibleHTML(sv.Token)
		if strings.HasPrefix(sv.Token, "sin token") {
			token = "<span class=\"muted\">" + esc(sv.Token) + "</span>"
		}
		b.WriteString("<tr><td>" + esc(sv.Nombre) + "</td><td>" + estado +
			"</td><td>" + esc(sv.Puerto) + "</td><td>" + token + "</td></tr>")
	}
	b.WriteString("</table><p class=\"muted\">Instalar o desactivar protocolos en la pestaña Protocolos.</p></div>")
	s.pagina(w, r, ses, "Estado", "/", b.String())
}

// ---------- Login / logout ----------

func (s *servidor) hLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		r.ParseForm()
		ip := ipCliente(r)
		if s.loginBloqueado(ip) {
			http.Redirect(w, r, "/login?err="+url.QueryEscape("Demasiados intentos, espera 5 minutos"), http.StatusSeeOther)
			return
		}
		usuario := strings.TrimSpace(r.FormValue("usuario"))
		clave := r.FormValue("clave")
		if adminUsuario(s.cfg.Conf) == "" {
			http.Redirect(w, r, "/login?err="+url.QueryEscape("Aun no hay acceso creado: entra al menu vpnpack, Herramientas, Panel web"), http.StatusSeeOther)
			return
		}
		if !verificarAdmin(s.cfg.Conf, usuario, clave) {
			s.loginFallo(ip)
			log.Printf("login fallido desde %s", ip)
			http.Redirect(w, r, "/login?err="+url.QueryEscape("Usuario o clave incorrectos"), http.StatusSeeOther)
			return
		}
		s.loginOK(ip)
		token, _ := s.crearSesion(usuario)
		http.SetCookie(w, &http.Cookie{Name: "vpnpack_web", Value: token, Path: "/",
			HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode,
			MaxAge: 12 * 3600})
		log.Printf("login correcto desde %s", ip)
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	if s.sesionDe(r) != nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	cuerpo := "<div class=\"card\" style=\"max-width:420px;margin:40px auto\">" +
		"<h2>Entrar al panel</h2>" +
		"<form method=\"post\" action=\"/login\">" +
		"<label>Usuario</label><input name=\"usuario\" autocomplete=\"username\" required>" +
		"<label>Clave</label><input name=\"clave\" type=\"password\" autocomplete=\"current-password\" required>" +
		"<button style=\"width:100%\">Entrar</button></form>" +
		"<p class=\"muted\">El acceso se crea en el menu vpnpack, Herramientas, Panel web. " +
		"El certificado es autofirmado: el navegador avisara la primera vez.</p></div>"
	s.pagina(w, r, nil, "Entrar", "", cuerpo)
}

func (s *servidor) hLogout(w http.ResponseWriter, r *http.Request) {
	ses := s.auth(w, r)
	if ses == nil {
		return
	}
	if c, err := r.Cookie("vpnpack_web"); err == nil {
		s.borrarSesion(c.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: "vpnpack_web", Value: "", Path: "/",
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// ---------- Usuarios SSH (usuarios.db: usuario:limite:vence) ----------

type usuarioSSH struct {
	Nombre, Limite, Vence string
	Conectados            int
}

func (s *servidor) usuariosSSH() []usuarioSSH {
	var out []usuarioSSH
	for _, l := range lineasDB(s.cfg.path("usuarios.db")) {
		p := strings.Split(l, ":")
		if len(p) < 3 {
			continue
		}
		u := usuarioSSH{Nombre: p[0], Limite: p[1], Vence: p[2]}
		if salida, err := s.cfg.run("pgrep", "-u", u.Nombre, "-x", "sshd"); err == nil {
			u.Conectados = len(strings.Fields(salida))
		}
		out = append(out, u)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Nombre < out[j].Nombre })
	return out
}

func (s *servidor) hSSH(w http.ResponseWriter, r *http.Request) {
	ses := s.auth(w, r)
	if ses == nil {
		return
	}
	if r.Method == http.MethodPost {
		s.accionSSH(w, r)
		return
	}
	var b strings.Builder
	b.WriteString("<div class=\"card\"><h2>Crear usuario SSH</h2>" +
		"<form method=\"post\" action=\"/ssh\">" + csrfCampo(ses) +
		"<input type=\"hidden\" name=\"accion\" value=\"crear\"><div class=\"fila\">" +
		"<div><label>Usuario</label><input name=\"usuario\" required></div>" +
		"<div><label>Contraseña</label><input name=\"clave\" type=\"password\" required></div>" +
		"<div><label>Dias</label><input name=\"dias\" type=\"number\" value=\"30\" min=\"1\"></div>" +
		"<div><label>Limite conexiones</label><input name=\"limite\" type=\"number\" value=\"1\" min=\"1\" max=\"100\"></div>" +
		"</div><button>Crear</button></form></div>")
	b.WriteString("<div class=\"card\"><h2>Usuarios SSH</h2><table>" +
		"<tr><th>Usuario</th><th>Vence</th><th>Limite</th><th>Conectados</th><th>Acciones</th></tr>")
	for _, u := range s.usuariosSSH() {
		estado := ""
		if !vigente(u.Vence) {
			estado = " <span class=\"off\">vencido</span>"
		}
		b.WriteString("<tr><td>" + esc(u.Nombre) + "</td><td>" + esc(u.Vence) + estado +
			"</td><td>" + esc(u.Limite) + "</td><td>" + strconv.Itoa(u.Conectados) + "</td><td>" +
			"<form class=\"inline\" method=\"post\" action=\"/ssh\">" + csrfCampo(ses) +
			"<input type=\"hidden\" name=\"accion\" value=\"renovar\">" +
			"<input type=\"hidden\" name=\"usuario\" value=\"" + esc(u.Nombre) + "\">" +
			"<input name=\"dias\" type=\"number\" value=\"30\" min=\"1\" style=\"width:70px;display:inline\">" +
			"<button class=\"suave\">Renovar</button></form> " +
			"<form class=\"inline\" method=\"post\" action=\"/ssh\" onsubmit=\"return confirm('Borrar usuario?')\">" + csrfCampo(ses) +
			"<input type=\"hidden\" name=\"accion\" value=\"borrar\">" +
			"<input type=\"hidden\" name=\"usuario\" value=\"" + esc(u.Nombre) + "\">" +
			"<button class=\"peligro\">Borrar</button></form></td></tr>")
	}
	b.WriteString("</table>" +
		"<form method=\"post\" action=\"/ssh\" onsubmit=\"return confirm('Eliminar todos los vencidos?')\">" + csrfCampo(ses) +
		"<input type=\"hidden\" name=\"accion\" value=\"limpiar\"><button class=\"suave\">Eliminar vencidos</button></form></div>")
	b.WriteString("<div class=\"card\"><h2>Modificar usuario</h2>" +
		"<form method=\"post\" action=\"/ssh\">" + csrfCampo(ses) +
		"<input type=\"hidden\" name=\"accion\" value=\"modificar\"><div class=\"fila\">" +
		"<div><label>Usuario</label><input name=\"usuario\" required></div>" +
		"<div><label>Nueva contraseña (vacia = igual)</label><input name=\"clave\" type=\"password\"></div>" +
		"<div><label>Dias desde hoy (vacio = igual)</label><input name=\"dias\" type=\"number\" min=\"1\"></div>" +
		"<div><label>Limite (vacio = igual)</label><input name=\"limite\" type=\"number\" min=\"1\" max=\"100\"></div>" +
		"</div><button>Guardar</button></form>")
	if salida, err := s.cfg.run("who"); err == nil && strings.TrimSpace(salida) != "" {
		b.WriteString("<h3>Sesiones activas (who)</h3><pre>" + esc(salida) + "</pre>")
	}
	b.WriteString("</div>")
	s.pagina(w, r, ses, "Usuarios SSH", "/ssh", b.String())
}

func (s *servidor) accionSSH(w http.ResponseWriter, r *http.Request) {
	muGlobal.Lock()
	defer muGlobal.Unlock()
	db := s.cfg.path("usuarios.db")
	accion := r.FormValue("accion")
	usuario := strings.TrimSpace(r.FormValue("usuario"))
	fallo := func(err error) { redirErr(w, r, "/ssh", err) }

	switch accion {
	case "crear":
		clave := r.FormValue("clave")
		dias, err := diasValidos(r.FormValue("dias"), 30)
		if err != nil {
			fallo(err)
			return
		}
		limite, err := diasValidos(r.FormValue("limite"), 1)
		if err != nil || limite > 100 {
			fallo(errors.New("limite invalido"))
			return
		}
		if !reUsuarioSSH.MatchString(usuario) || usuariosSistema[usuario] {
			fallo(errors.New("usuario invalido o reservado"))
			return
		}
		if err := claveValida(clave); err != nil {
			fallo(err)
			return
		}
		if dbBuscar(db, usuario) != nil {
			fallo(errors.New("ya existe ese usuario"))
			return
		}
		vence := venceEn(dias)
		if _, err := s.cfg.run("useradd", "-M", "-s", "/bin/false", "-e", vence, usuario); err != nil {
			fallo(errors.New("no se pudo crear (quizas ya existe en el sistema)"))
			return
		}
		if _, err := s.cfg.runStdin(usuario+":"+clave+"\n", "chpasswd"); err != nil {
			s.cfg.run("userdel", "-r", usuario)
			fallo(errors.New("no se pudo poner la contrasena"))
			return
		}
		if err := dbGuardar(db, usuario, fmt.Sprintf("%s:%d:%s", usuario, limite, vence)); err != nil {
			fallo(err)
			return
		}
		redir(w, r, "/ssh", "creado")
	case "borrar", "renovar", "modificar":
		// Solo usuarios de la base de VPNPACK, nunca cuentas del sistema.
		fila := dbBuscar(db, usuario)
		if fila == nil || len(fila) < 3 || usuariosSistema[usuario] {
			fallo(errors.New("ese usuario no esta en VPNPACK"))
			return
		}
		limite, vence := fila[1], fila[2]
		if accion == "borrar" {
			s.cfg.run("pkill", "-u", usuario)
			s.cfg.run("userdel", "-r", usuario)
			if _, err := dbBorrar(db, usuario); err != nil {
				fallo(err)
				return
			}
			redir(w, r, "/ssh", "borrado")
			return
		}
		if accion == "renovar" {
			dias, err := diasValidos(r.FormValue("dias"), 30)
			if err != nil {
				fallo(err)
				return
			}
			vence = extender(vence, dias)
		} else {
			if clave := r.FormValue("clave"); clave != "" {
				if err := claveValida(clave); err != nil {
					fallo(err)
					return
				}
				if _, err := s.cfg.runStdin(usuario+":"+clave+"\n", "chpasswd"); err != nil {
					fallo(errors.New("no se pudo cambiar la contrasena"))
					return
				}
			}
			if strings.TrimSpace(r.FormValue("dias")) != "" {
				dias, err := diasValidos(r.FormValue("dias"), 30)
				if err != nil {
					fallo(err)
					return
				}
				vence = venceEn(dias)
			}
			if strings.TrimSpace(r.FormValue("limite")) != "" {
				n, err := diasValidos(r.FormValue("limite"), 1)
				if err != nil || n > 100 {
					fallo(errors.New("limite invalido"))
					return
				}
				limite = strconv.Itoa(n)
			}
		}
		s.cfg.run("chage", "-E", vence, usuario)
		s.cfg.run("usermod", "-U", usuario)
		if err := dbGuardar(db, usuario, usuario+":"+limite+":"+vence); err != nil {
			fallo(err)
			return
		}
		redir(w, r, "/ssh", "actualizado")
	case "limpiar":
		for _, l := range lineasDB(db) {
			p := strings.Split(l, ":")
			if len(p) >= 3 && !vigente(p[2]) && !usuariosSistema[p[0]] {
				s.cfg.run("pkill", "-u", p[0])
				s.cfg.run("userdel", "-r", p[0])
				dbBorrar(db, p[0])
			}
		}
		redir(w, r, "/ssh", "limpio")
	default:
		fallo(errors.New("accion desconocida"))
	}
}

// ---------- V2Ray/Xray (v2ray.db: nombre:credencial:vence:protocolo) ----------

func (s *servidor) nginxV2Ray() (puerto, dominio string, tls bool) {
	cs := campos(s.cfg.path("v2ray.nginx"))
	puerto = campo(cs, 0, "")
	dominio = campo(cs, 1, "-")
	tls = campo(cs, 2, "0") == "1"
	if puerto == "" {
		if tls && dominio != "-" {
			puerto = "443"
		} else {
			puerto = "80"
		}
	}
	return
}

func (s *servidor) hysteriaConf() (puerto string, activo bool, obfs, sni string) {
	cs := campos(s.cfg.path("v2ray.hysteria"))
	puerto = campo(cs, 0, "443")
	activo = campo(cs, 1, "0") == "1"
	obfs = campo(cs, 2, "-")
	sni = campo(cs, 3, "-")
	return
}

func (s *servidor) guardarHysteriaConf(puerto string, activo bool, obfs, sni string) error {
	a := "0"
	if activo {
		a = "1"
	}
	if obfs == "" {
		obfs = "-"
	}
	if sni == "" {
		sni = "-"
	}
	return escribirAtomico(s.cfg.path("v2ray.hysteria"),
		fmt.Sprintf("%s %s %s %s\n", puerto, a, obfs, sni), 0o600)
}

// hysteriaCertificados: Let's Encrypt si hay dominio con TLS, si no
// autofirmado en $CONF (igual que el script).
func (s *servidor) hysteriaCertificados() (crt, key, tipo, dominio string, err error) {
	_, dom, tls := s.nginxV2Ray()
	if tls && dom != "-" {
		c := filepath.Join(s.cfg.LEDir, dom, "fullchain.pem")
		k := filepath.Join(s.cfg.LEDir, dom, "privkey.pem")
		if _, e1 := os.Stat(c); e1 == nil {
			if _, e2 := os.Stat(k); e2 == nil {
				return c, k, "letsencrypt", dom, nil
			}
		}
	}
	_, _, _, sniConf := s.hysteriaConf()
	san := "vpnpack.local"
	if sniConf != "-" {
		san = sniConf
	} else if dom != "-" {
		san = dom
	}
	crt = s.cfg.path("hysteria.crt")
	key = s.cfg.path("hysteria.key")
	if err := certificadoGenerico(crt, key, san); err != nil {
		return "", "", "", "", err
	}
	return crt, key, "autofirmado", dom, nil
}

// xrayRegenerar replica xray_regenerar del script: inbounds VLESS/
// VMess ws en 127.0.0.1 y Hysteria2 si esta activo, validando con
// xray run -test y revirtiendo si Xray no reinicia.
func (s *servidor) xrayRegenerar() error {
	c := s.cfg
	puertos := campos(c.path("v2ray.puertos"))
	pv, _ := strconv.Atoi(campo(puertos, 0, "10001"))
	if pv == 0 {
		pv = 10001
	}
	pm, _ := strconv.Atoi(campo(puertos, 1, ""))
	if pm == 0 {
		pm = pv + 1
	}
	hyPuertoS, hyActivo, hyObfs, _ := s.hysteriaConf()
	hyPuerto, _ := strconv.Atoi(hyPuertoS)

	type cliente map[string]interface{}
	var vless, vmess, hy []cliente
	for _, l := range lineasDB(c.path("v2ray.db")) {
		p := strings.Split(l, ":")
		if len(p) < 3 || p[0] == "" || p[1] == "" || !vigente(p[2]) {
			continue
		}
		proto := "vless"
		if len(p) >= 4 && p[3] != "" {
			proto = strings.ToLower(p[3])
		}
		switch proto {
		case "vmess":
			vmess = append(vmess, cliente{"id": p[1], "alterId": 0, "email": p[0]})
		case "hysteria2":
			hy = append(hy, cliente{"auth": p[1], "email": p[0]})
		default:
			vless = append(vless, cliente{"id": p[1], "email": p[0]})
		}
	}
	if vless == nil {
		vless = []cliente{}
	}
	if vmess == nil {
		vmess = []cliente{}
	}
	if hy == nil {
		hy = []cliente{}
	}
	inbounds := []map[string]interface{}{
		{"tag": "vless-in", "listen": "127.0.0.1", "port": pv, "protocol": "vless",
			"settings": map[string]interface{}{"clients": vless, "decryption": "none"},
			"streamSettings": map[string]interface{}{"network": "ws", "security": "none",
				"wsSettings": map[string]interface{}{"path": "/vless"}}},
		{"tag": "vmess-in", "listen": "127.0.0.1", "port": pm, "protocol": "vmess",
			"settings": map[string]interface{}{"clients": vmess},
			"streamSettings": map[string]interface{}{"network": "ws", "security": "none",
				"wsSettings": map[string]interface{}{"path": "/vmess"}}},
	}
	if hyActivo {
		crt, key, _, _, err := s.hysteriaCertificados()
		if err != nil {
			return errors.New("no se pudo preparar el certificado de Hysteria2")
		}
		stream := map[string]interface{}{
			"network": "hysteria", "security": "tls",
			"tlsSettings": map[string]interface{}{"alpn": []string{"h3"},
				"rejectUnknownSni": false,
				"certificates":     []map[string]string{{"certificateFile": crt, "keyFile": key}}},
			"hysteriaSettings": map[string]interface{}{"version": 2},
		}
		if hyObfs != "-" {
			stream["finalmask"] = map[string]interface{}{"udp": []map[string]interface{}{
				{"type": "salamander", "settings": map[string]string{"password": hyObfs}}}}
		}
		inbounds = append(inbounds, map[string]interface{}{
			"tag": "hysteria-in", "port": hyPuerto, "protocol": "hysteria",
			"settings":       map[string]interface{}{"version": 2, "users": hy},
			"streamSettings": stream})
	}
	confJSON, err := json.Marshal(map[string]interface{}{
		"log":       map[string]string{"loglevel": "warning"},
		"inbounds":  inbounds,
		"outbounds": []map[string]string{{"protocol": "freedom"}},
	})
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(c.XrayConf), 0o755); err != nil {
		return err
	}
	tmp := c.XrayConf + ".tmp-web.json"
	if err := os.WriteFile(tmp, append(confJSON, '\n'), 0o644); err != nil {
		return err
	}
	if _, err := exec.LookPath("xray"); err == nil {
		if _, err := c.run("xray", "run", "-test", "-config", tmp); err != nil {
			os.Remove(tmp)
			return errors.New("la config de Xray no valido; se conserva la anterior")
		}
	}
	respaldo := leerArchivo(c.XrayConf)
	if err := os.Rename(tmp, c.XrayConf); err != nil {
		return err
	}
	if _, err := exec.LookPath("xray"); err == nil && s.servicioActivo("xray") {
		if _, err := c.run("systemctl", "restart", "xray"); err != nil {
			if respaldo != "" {
				escribirAtomico(c.XrayConf, respaldo, 0o644)
				c.run("systemctl", "restart", "xray")
			}
			return errors.New("Xray no reinicio; config anterior restaurada")
		}
	}
	return nil
}

// v2rayEnlace replica v2ray_enlace del script.
func (s *servidor) v2rayEnlace(nombre, credencial, proto string) string {
	puerto, dominio, tls := s.nginxV2Ray()
	direccion := dominio
	if dominio == "-" {
		direccion = s.ipPublica()
	}
	if proto == "hysteria2" {
		hyPuerto, _, hyObfs, hySNI := s.hysteriaConf()
		sni := hySNI
		if sni == "-" {
			if dominio != "-" {
				sni = dominio
			} else {
				sni = "vpnpack.local"
			}
		}
		enlace := fmt.Sprintf("hysteria2://%s@%s:%s?sni=%s", credencial, direccion, hyPuerto, sni)
		if hyObfs != "-" {
			enlace += "&obfs=salamander&obfs-password=" + hyObfs
		}
		if crt, _, tipo, dom, err := s.hysteriaCertificados(); err == nil {
			if tipo != "letsencrypt" || sni != dom {
				if pin := pinCertificado(crt); pin != "" {
					enlace += "&pcs=" + pin
				}
			}
		}
		return enlace + "#VPNPACK-" + nombre
	}
	seguridad, sni, alpn := "none", "", ""
	if tls && dominio != "-" {
		seguridad, sni, alpn = "tls", dominio, "http/1.1"
	}
	// Con el frente 443 activo, V2Ray entra por el frente: TLS
	// con certificado autofirmado y SNI/Host libres en la app,
	// asi que el enlace lleva el pin (pcs) para que Xray lo
	// verifique sin depender del nombre. El SNI/Host del enlace
	// es la direccion; el usuario los cambia por su bug-host y
	// el pin sigue valiendo. Sin pin disponible va igual en TLS
	// (la app puede fijarlo al conectar si se le permite).
	pin := ""
	if s.frenteActivo() {
		puerto = campo(campos(s.cfg.path("frente.conf")), 0, "443")
		seguridad, sni, alpn = "tls", direccion, "http/1.1"
		pin = s.frentePin()
	}
	if proto == "vmess" {
		tlsJSON := ""
		if seguridad == "tls" {
			tlsJSON = "tls"
		}
		camposVMess := map[string]string{
			"v": "2", "ps": "VPNPACK-" + nombre, "add": direccion, "port": puerto,
			"id": credencial, "aid": "0", "scy": "auto", "net": "ws", "type": "none",
			"host": direccion, "path": "/vmess", "tls": tlsJSON, "sni": sni, "alpn": alpn}
		if pin != "" {
			camposVMess["pcs"] = pin
		}
		jsonVMess, _ := json.Marshal(camposVMess)
		return "vmess://" + base64.StdEncoding.EncodeToString(jsonVMess)
	}
	if seguridad == "tls" {
		enlace := fmt.Sprintf("vless://%s@%s:%s?encryption=none&security=tls&type=ws&host=%s&path=%%2Fvless&sni=%s&alpn=http%%2F1.1",
			credencial, direccion, puerto, direccion, sni)
		if pin != "" {
			enlace += "&pcs=" + pin
		}
		return enlace + "#VPNPACK-" + nombre
	}
	return fmt.Sprintf("vless://%s@%s:%s?encryption=none&security=none&type=ws&host=%s&path=%%2Fvless#VPNPACK-%s",
		credencial, direccion, puerto, direccion, nombre)
}

func (s *servidor) hV2Ray(w http.ResponseWriter, r *http.Request) {
	ses := s.auth(w, r)
	if ses == nil {
		return
	}
	if r.Method == http.MethodPost {
		s.accionV2Ray(w, r, ses)
		return
	}
	puerto, dominio, tls := s.nginxV2Ray()
	hyPuerto, hyActivo, hyObfs, _ := s.hysteriaConf()
	var b strings.Builder
	b.WriteString("<div class=\"card\"><h2>V2Ray / Xray</h2><p class=\"muted\">Publico :" +
		esc(puerto) + " · rutas /vless y /vmess · dominio " + esc(dominio) +
		" · TLS " + map[bool]string{true: "si", false: "no"}[tls] +
		" · Hysteria2 UDP :" + esc(hyPuerto) + " " +
		map[bool]string{true: "<span class=\"on\">activo</span>", false: "<span class=\"off\">desactivado</span>"}[hyActivo])
	b.WriteString("</p><p>Token: <span class=\"muted\">sin token (UUID/clave por usuario)</span>")
	if hyObfs != "-" && hyObfs != "" {
		b.WriteString(" · Salamander: " + tokenVisibleHTML(hyObfs))
	}
	if s.frenteActivo() {
		b.WriteString("</p><p class=\"muted\">Frente 443 activo: los enlaces VLESS/VMess salen por el 443 con TLS, pin (pcs) y SNI/Host libres en la app.")
	}
	b.WriteString("</p><p class=\"muted\">Instalar, dominio/TLS y puerto Hysteria2/Salamander: pestaña Protocolos o menu vpnpack.</p></div>")
	b.WriteString("<div class=\"card\"><h2>Crear usuario</h2>" +
		"<form method=\"post\" action=\"/v2ray\">" + csrfCampo(ses) +
		"<input type=\"hidden\" name=\"accion\" value=\"crear\"><div class=\"fila\">" +
		"<div><label>Nombre</label><input name=\"nombre\" required></div>" +
		"<div><label>Protocolo</label><select name=\"proto\">" +
		"<option value=\"vless\">VLESS</option><option value=\"vmess\">VMess</option>" +
		"<option value=\"hysteria2\">Hysteria2</option></select></div>" +
		"<div><label>Dias</label><input name=\"dias\" type=\"number\" value=\"30\" min=\"1\"></div>" +
		"<div><label>Clave Hysteria2 (vacia = generar)</label><input name=\"clave\"></div>" +
		"</div><button>Crear</button></form></div>")
	b.WriteString("<div class=\"card\"><h2>Usuarios</h2><table>" +
		"<tr><th>Nombre</th><th>Proto</th><th>Vence</th><th>Acciones</th></tr>")
	for _, l := range lineasDB(s.cfg.path("v2ray.db")) {
		p := strings.Split(l, ":")
		if len(p) < 3 {
			continue
		}
		proto := "vless"
		if len(p) >= 4 && p[3] != "" {
			proto = p[3]
		}
		estado := ""
		if !vigente(p[2]) {
			estado = " <span class=\"off\">vencido</span>"
		}
		b.WriteString("<tr><td>" + esc(p[0]) + "</td><td>" + esc(proto) + "</td><td>" +
			esc(p[2]) + estado + "</td><td>" + accionesUsuario(ses, "/v2ray", p[0]) + "</td></tr>")
	}
	b.WriteString("</table>" + formLimpiar(ses, "/v2ray") + "</div>")
	s.pagina(w, r, ses, "V2Ray", "/v2ray", b.String())
}

// accionesUsuario: ver enlace/config, renovar, borrar (POST con CSRF).
func accionesUsuario(ses *sesion, ruta, nombre string) string {
	return "<form class=\"inline\" method=\"post\" action=\"" + ruta + "\">" + csrfCampo(ses) +
		"<input type=\"hidden\" name=\"accion\" value=\"enlace\">" +
		"<input type=\"hidden\" name=\"nombre\" value=\"" + esc(nombre) + "\">" +
		"<button class=\"suave\">Ver enlace</button></form> " +
		"<form class=\"inline\" method=\"post\" action=\"" + ruta + "\">" + csrfCampo(ses) +
		"<input type=\"hidden\" name=\"accion\" value=\"renovar\">" +
		"<input type=\"hidden\" name=\"nombre\" value=\"" + esc(nombre) + "\">" +
		"<input name=\"dias\" type=\"number\" value=\"30\" min=\"1\" style=\"width:70px;display:inline\">" +
		"<button class=\"suave\">Renovar</button></form> " +
		"<form class=\"inline\" method=\"post\" action=\"" + ruta + "\" onsubmit=\"return confirm('Borrar?')\">" + csrfCampo(ses) +
		"<input type=\"hidden\" name=\"accion\" value=\"borrar\">" +
		"<input type=\"hidden\" name=\"nombre\" value=\"" + esc(nombre) + "\">" +
		"<button class=\"peligro\">Borrar</button></form>"
}

func formLimpiar(ses *sesion, ruta string) string {
	return "<form method=\"post\" action=\"" + ruta + "\" onsubmit=\"return confirm('Eliminar vencidos?')\">" +
		csrfCampo(ses) + "<input type=\"hidden\" name=\"accion\" value=\"limpiar\">" +
		"<button class=\"suave\">Eliminar vencidos</button></form>"
}

// paginaSecreto muestra un enlace/config con copiar (solo tras login).
func (s *servidor) paginaSecreto(w http.ResponseWriter, r *http.Request, ses *sesion, titulo, activo, texto string) {
	id := "sec" + tokenAleatorio(4)
	cuerpo := "<div class=\"card\"><h2>" + esc(titulo) + "</h2>" +
		"<textarea id=\"" + id + "\" rows=\"8\" readonly>" + esc(texto) + "</textarea>" +
		"<button onclick=\"copiar('" + id + "')\">Copiar</button> " +
		"<a class=\"btn\" href=\"" + activo + "\">Volver</a>" +
		"<p class=\"muted\">Es secreto: no lo compartas.</p></div>"
	s.pagina(w, r, ses, titulo, activo, cuerpo)
}

func (s *servidor) accionV2Ray(w http.ResponseWriter, r *http.Request, ses *sesion) {
	muGlobal.Lock()
	defer muGlobal.Unlock()
	db := s.cfg.path("v2ray.db")
	accion := r.FormValue("accion")
	nombre := strings.TrimSpace(r.FormValue("nombre"))
	fallo := func(err error) { redirErr(w, r, "/v2ray", err) }
	// Respaldo para revertir si la regeneracion no valida.
	respaldoDB := leerArchivo(db)
	respaldoHy := leerArchivo(s.cfg.path("v2ray.hysteria"))
	respaldoXray := leerArchivo(s.cfg.XrayConf)
	revertir := func() {
		escribirAtomico(db, respaldoDB, 0o600)
		if respaldoHy != "" {
			escribirAtomico(s.cfg.path("v2ray.hysteria"), respaldoHy, 0o600)
		}
		if respaldoXray != "" {
			escribirAtomico(s.cfg.XrayConf, respaldoXray, 0o644)
		}
	}
	aplicar := func(ok string) {
		if err := s.xrayRegenerar(); err != nil {
			revertir()
			fallo(err)
			return
		}
		if _, err := exec.LookPath("xray"); err != nil {
			redir(w, r, "/v2ray", "sin-xray")
			return
		}
		redir(w, r, "/v2ray", ok)
	}

	switch accion {
	case "crear":
		proto := r.FormValue("proto")
		if proto != "vmess" && proto != "vless" && proto != "hysteria2" {
			fallo(errors.New("protocolo invalido"))
			return
		}
		if !reNombre.MatchString(nombre) {
			fallo(errors.New("nombre invalido (letras, numeros, _ . -)"))
			return
		}
		if dbBuscar(db, nombre) != nil {
			fallo(errors.New("ya existe ese usuario"))
			return
		}
		dias, err := diasValidos(r.FormValue("dias"), 30)
		if err != nil {
			fallo(err)
			return
		}
		credencial := nuevoUUID()
		if proto == "hysteria2" {
			credencial = strings.TrimSpace(r.FormValue("clave"))
			if credencial == "" {
				credencial = tokenAleatorio(12)
			} else if !reClaveHy.MatchString(credencial) {
				fallo(errors.New("clave Hysteria2 invalida: minimo 4, letras/numeros y . _ ~ -"))
				return
			}
			hyPuerto, hyActivo, hyObfs, hySNI := s.hysteriaConf()
			if !hyActivo {
				// Como el menu: el primer usuario Hysteria2 lo activa
				// con el puerto guardado (defecto 443/udp).
				if err := s.guardarHysteriaConf(hyPuerto, true, hyObfs, hySNI); err != nil {
					fallo(err)
					return
				}
				s.cfg.run("ufw", "allow", hyPuerto+"/udp")
			}
		}
		vence := venceEn(dias)
		if err := dbGuardar(db, nombre, fmt.Sprintf("%s:%s:%s:%s", nombre, credencial, vence, proto)); err != nil {
			revertir()
			fallo(err)
			return
		}
		if err := s.xrayRegenerar(); err != nil {
			revertir()
			fallo(err)
			return
		}
		s.paginaSecreto(w, r, ses, "Enlace de "+nombre, "/v2ray", s.v2rayEnlace(nombre, credencial, proto))
	case "borrar":
		if ok, err := dbBorrar(db, nombre); err != nil || !ok {
			revertir()
			fallo(errors.New("no existe"))
			return
		}
		aplicar("borrado")
	case "renovar":
		fila := dbBuscar(db, nombre)
		if fila == nil || len(fila) < 3 {
			fallo(errors.New("no existe"))
			return
		}
		dias, err := diasValidos(r.FormValue("dias"), 30)
		if err != nil {
			fallo(err)
			return
		}
		proto := "vless"
		if len(fila) >= 4 && fila[3] != "" {
			proto = fila[3]
		}
		dbGuardar(db, nombre, fmt.Sprintf("%s:%s:%s:%s", nombre, fila[1], extender(fila[2], dias), proto))
		aplicar("renovado")
	case "enlace":
		fila := dbBuscar(db, nombre)
		if fila == nil || len(fila) < 3 {
			fallo(errors.New("no existe"))
			return
		}
		proto := "vless"
		if len(fila) >= 4 && fila[3] != "" {
			proto = fila[3]
		}
		s.paginaSecreto(w, r, ses, "Enlace de "+nombre, "/v2ray", s.v2rayEnlace(nombre, fila[1], proto))
	case "limpiar":
		for _, l := range lineasDB(db) {
			p := strings.Split(l, ":")
			if len(p) >= 3 && !vigente(p[2]) {
				dbBorrar(db, p[0])
			}
		}
		aplicar("limpio")
	default:
		fallo(errors.New("accion desconocida"))
	}
}

// ---------- XLESS (xless.db: nombre:uuid:vence) ----------

func (s *servidor) xlessEnlace(nombre, uuid string) string {
	conf := campos(s.cfg.path("xless.nginx"))
	ruta := campo(conf, 0, "/xless")
	_, dominio, tls := s.nginxV2Ray()
	host := s.ipPublica()
	sni := ""
	if dominio != "-" {
		host = dominio
		if tls {
			sni = dominio
		}
	}
	return fmt.Sprintf("xless://%s@%s:%s?ruta=%s&tls=1&sni=%s&host=&tipo=ws#%s",
		uuid, host, s.puertoPublico(conf), strings.ReplaceAll(ruta, "/", "%2F"), sni, nombre)
}

func (s *servidor) hXless(w http.ResponseWriter, r *http.Request) {
	ses := s.auth(w, r)
	if ses == nil {
		return
	}
	if r.Method == http.MethodPost {
		s.accionXless(w, r, ses)
		return
	}
	conf := campos(s.cfg.path("xless.nginx"))
	var b strings.Builder
	b.WriteString("<div class=\"card\"><h2>XLESS</h2><p class=\"muted\">Ruta " +
		esc(campo(conf, 0, "/xless")) + " · puerto publico " + esc(s.puertoPublico(conf)) +
		" · TLS directo " + esc(campo(conf, 4, "8446")) + " · " +
		map[bool]string{true: "<span class=\"on\">activo</span>", false: "<span class=\"off\">desactivado</span>"}[campo(conf, 2, "0") == "1"] +
		"</p><p>Puerto: <b>" + esc(s.puertoPublico(conf)) + "</b> · Token: " +
		"<span class=\"muted\">sin token (UUID por usuario)</span></p></div>")
	b.WriteString("<div class=\"card\"><h2>Crear usuario</h2>" +
		"<form method=\"post\" action=\"/xless\">" + csrfCampo(ses) +
		"<input type=\"hidden\" name=\"accion\" value=\"crear\"><div class=\"fila\">" +
		"<div><label>Nombre</label><input name=\"nombre\" required></div>" +
		"<div><label>Dias</label><input name=\"dias\" type=\"number\" value=\"30\" min=\"1\"></div>" +
		"</div><button>Crear</button></form></div>")
	b.WriteString("<div class=\"card\"><h2>Usuarios</h2><table>" +
		"<tr><th>Nombre</th><th>Vence</th><th>UUID</th><th>Acciones</th></tr>")
	for _, l := range lineasDB(s.cfg.path("xless.db")) {
		p := strings.Split(l, ":")
		if len(p) < 3 {
			continue
		}
		estado := ""
		if !vigente(p[2]) {
			estado = " <span class=\"off\">vencido</span>"
		}
		corto := p[1]
		if len(corto) > 8 {
			corto = corto[:8]
		}
		b.WriteString("<tr><td>" + esc(p[0]) + "</td><td>" + esc(p[2]) + estado +
			"</td><td>" + esc(corto) + "…</td><td>" + accionesUsuario(ses, "/xless", p[0]) + "</td></tr>")
	}
	b.WriteString("</table>" + formLimpiar(ses, "/xless") + "</div>")
	s.pagina(w, r, ses, "XLESS", "/xless", b.String())
}

func (s *servidor) accionXless(w http.ResponseWriter, r *http.Request, ses *sesion) {
	muGlobal.Lock()
	defer muGlobal.Unlock()
	db := s.cfg.path("xless.db")
	nombre := strings.TrimSpace(r.FormValue("nombre"))
	fallo := func(err error) { redirErr(w, r, "/xless", err) }
	switch r.FormValue("accion") {
	case "crear":
		if !reNombre.MatchString(nombre) {
			fallo(errors.New("nombre invalido (letras, numeros, _ . -)"))
			return
		}
		if dbBuscar(db, nombre) != nil {
			fallo(errors.New("ya existe ese usuario"))
			return
		}
		dias, err := diasValidos(r.FormValue("dias"), 30)
		if err != nil {
			fallo(err)
			return
		}
		uuid := nuevoUUID()
		if err := dbGuardar(db, nombre, fmt.Sprintf("%s:%s:%s", nombre, uuid, venceEn(dias))); err != nil {
			fallo(err)
			return
		}
		s.paginaSecreto(w, r, ses, "Enlace de "+nombre, "/xless", s.xlessEnlace(nombre, uuid))
	case "borrar":
		if ok, err := dbBorrar(db, nombre); err != nil || !ok {
			fallo(errors.New("no existe"))
			return
		}
		redir(w, r, "/xless", "borrado")
	case "renovar":
		fila := dbBuscar(db, nombre)
		if fila == nil || len(fila) < 3 {
			fallo(errors.New("no existe"))
			return
		}
		dias, err := diasValidos(r.FormValue("dias"), 30)
		if err != nil {
			fallo(err)
			return
		}
		dbGuardar(db, nombre, fmt.Sprintf("%s:%s:%s", nombre, fila[1], extender(fila[2], dias)))
		redir(w, r, "/xless", "renovado")
	case "enlace":
		fila := dbBuscar(db, nombre)
		if fila == nil || len(fila) < 3 {
			fallo(errors.New("no existe"))
			return
		}
		s.paginaSecreto(w, r, ses, "Enlace de "+nombre, "/xless", s.xlessEnlace(nombre, fila[1]))
	case "limpiar":
		for _, l := range lineasDB(db) {
			p := strings.Split(l, ":")
			if len(p) >= 3 && !vigente(p[2]) {
				dbBorrar(db, p[0])
			}
		}
		redir(w, r, "/xless", "limpio")
	default:
		fallo(errors.New("accion desconocida"))
	}
}

// ---------- WireGuard WS (wgws-peers.db: nombre:ip:privada:publica:vence) ----------

func (s *servidor) wgLlavesServidor() error {
	priv := s.cfg.path("wgws-server.key")
	pub := s.cfg.path("wgws-server.pub")
	if strings.TrimSpace(leerArchivo(priv)) != "" && strings.TrimSpace(leerArchivo(pub)) != "" {
		return nil
	}
	clave, err := s.cfg.run("wg", "genkey")
	if err != nil {
		return errors.New("falta wireguard-tools: instala WireGuard WS primero")
	}
	clave = strings.TrimSpace(clave)
	publica, err := s.cfg.runStdin(clave+"\n", "wg", "pubkey")
	if err != nil {
		return errors.New("no se pudo generar la llave del servidor")
	}
	if err := escribirAtomico(priv, clave+"\n", 0o600); err != nil {
		return err
	}
	return escribirAtomico(pub, strings.TrimSpace(publica)+"\n", 0o644)
}

func (s *servidor) wgSalida() string {
	if out, err := s.cfg.run("ip", "route", "get", "1.1.1.1"); err == nil {
		f := strings.Fields(out)
		for i, x := range f {
			if x == "dev" && i+1 < len(f) {
				return f[i+1]
			}
		}
	}
	return "eth0"
}

// wgGenerarConf replica wgws_generar_conf del script.
func (s *servidor) wgGenerarConf() error {
	if err := s.wgLlavesServidor(); err != nil {
		return err
	}
	conf := campos(s.cfg.path("wgws.nginx"))
	puerto := campo(conf, 4, "51820")
	priv := strings.TrimSpace(leerArchivo(s.cfg.path("wgws-server.key")))
	salida := s.wgSalida()
	var b strings.Builder
	b.WriteString("# VPNPACK - WireGuard WS (solo lo alcanza el puente en local)\n[Interface]\n" +
		"Address = 10.66.0.1/24\nListenPort = " + puerto + "\nPrivateKey = " + priv + "\n" +
		"PostUp = sysctl -w net.ipv4.ip_forward=1 >/dev/null; " +
		"iptables -w -t nat -C POSTROUTING -s 10.66.0.0/24 -o " + salida + " -j MASQUERADE 2>/dev/null || iptables -w -t nat -A POSTROUTING -s 10.66.0.0/24 -o " + salida + " -j MASQUERADE; " +
		"iptables -w -C FORWARD -i wg-vpnpack -j ACCEPT 2>/dev/null || iptables -w -A FORWARD -i wg-vpnpack -j ACCEPT; " +
		"iptables -w -C FORWARD -o wg-vpnpack -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || iptables -w -A FORWARD -o wg-vpnpack -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT; " +
		"iptables -w -C INPUT -p udp --dport " + puerto + " ! -i lo -j DROP 2>/dev/null || iptables -w -I INPUT 1 -p udp --dport " + puerto + " ! -i lo -j DROP\n" +
		"PostDown = iptables -w -t nat -D POSTROUTING -s 10.66.0.0/24 -o " + salida + " -j MASQUERADE 2>/dev/null || true; " +
		"iptables -w -D FORWARD -i wg-vpnpack -j ACCEPT 2>/dev/null || true; " +
		"iptables -w -D FORWARD -o wg-vpnpack -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || true; " +
		"iptables -w -D INPUT -p udp --dport " + puerto + " ! -i lo -j DROP 2>/dev/null || true\n")
	for _, l := range lineasDB(s.cfg.path("wgws-peers.db")) {
		p := strings.Split(l, ":")
		if len(p) >= 5 && p[0] != "" && p[3] != "" && p[1] != "" && vigente(p[4]) {
			b.WriteString(fmt.Sprintf("\n# %s (vence %s)\n[Peer]\nPublicKey = %s\nAllowedIPs = %s/32\n",
				p[0], p[4], p[3], p[1]))
		}
	}
	return escribirAtomico(s.cfg.WGConfFile, b.String(), 0o600)
}

func (s *servidor) wgInterfazArriba() bool {
	_, err := s.cfg.run("wg", "show", "wg-vpnpack")
	return err == nil
}

func (s *servidor) wgConfigTexto(nombre, ip, privada, vence string) string {
	conf := campos(s.cfg.path("wgws.nginx"))
	token := strings.TrimSpace(leerArchivo(s.cfg.path("wgws.token")))
	return fmt.Sprintf("Config para la app (WireGuard WS) - %s\nVence: %s\n"+
		"Servidor: %s  Puerto: %s\nRuta: %s  Token: %s\nSNI y Host: libres. Sin payload.\n\n"+
		"[Interface]\nPrivateKey = %s\nAddress = %s/32\nDNS = 1.1.1.1\nMTU = 1280\n\n"+
		"[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n\n"+
		"Sin Endpoint UDP: en modo WireGuard WS la app manda los paquetes por el websocket.\n"+
		"La llave privada y el token son secretos.",
		nombre, vence, s.ipPublica(), s.puertoPublico(conf), campo(conf, 0, "/wg"),
		token, privada, ip, strings.TrimSpace(leerArchivo(s.cfg.path("wgws-server.pub"))))
}

func (s *servidor) hWG(w http.ResponseWriter, r *http.Request) {
	ses := s.auth(w, r)
	if ses == nil {
		return
	}
	if r.Method == http.MethodPost {
		s.accionWG(w, r, ses)
		return
	}
	conf := campos(s.cfg.path("wgws.nginx"))
	var b strings.Builder
	b.WriteString("<div class=\"card\"><h2>WireGuard WS</h2><p class=\"muted\">Ruta " +
		esc(campo(conf, 0, "/wg")) + " · puerto publico " + esc(s.puertoPublico(conf)) +
		" · WG UDP local " + esc(campo(conf, 4, "51820")) + " · " +
		map[bool]string{true: "<span class=\"on\">activo</span>", false: "<span class=\"off\">desactivado</span>"}[campo(conf, 2, "0") == "1"] +
		"</p><p>Puerto: <b>" + esc(s.puertoPublico(conf)) + "</b> · Token: " +
		tokenVisibleHTML(s.leerSecreto("wgws.token")) + "</p></div>")
	b.WriteString("<div class=\"card\"><h2>Crear peer</h2>" +
		"<form method=\"post\" action=\"/wg\">" + csrfCampo(ses) +
		"<input type=\"hidden\" name=\"accion\" value=\"crear\"><div class=\"fila\">" +
		"<div><label>Nombre</label><input name=\"nombre\" required></div>" +
		"<div><label>Dias</label><input name=\"dias\" type=\"number\" value=\"30\" min=\"1\"></div>" +
		"</div><button>Crear</button></form></div>")
	b.WriteString("<div class=\"card\"><h2>Peers</h2><table>" +
		"<tr><th>Peer</th><th>IP</th><th>Vence</th><th>Acciones</th></tr>")
	for _, l := range lineasDB(s.cfg.path("wgws-peers.db")) {
		p := strings.Split(l, ":")
		if len(p) < 5 {
			continue
		}
		estado := ""
		if !vigente(p[4]) {
			estado = " <span class=\"off\">vencido</span>"
		}
		b.WriteString("<tr><td>" + esc(p[0]) + "</td><td>" + esc(p[1]) + "</td><td>" +
			esc(p[4]) + estado + "</td><td>" + accionesUsuario(ses, "/wg", p[0]) + "</td></tr>")
	}
	b.WriteString("</table>" + formLimpiar(ses, "/wg") + "</div>")
	s.pagina(w, r, ses, "WireGuard WS", "/wg", b.String())
}

func (s *servidor) accionWG(w http.ResponseWriter, r *http.Request, ses *sesion) {
	muGlobal.Lock()
	defer muGlobal.Unlock()
	db := s.cfg.path("wgws-peers.db")
	nombre := strings.TrimSpace(r.FormValue("nombre"))
	fallo := func(err error) { redirErr(w, r, "/wg", err) }
	switch r.FormValue("accion") {
	case "crear":
		if !reNombre.MatchString(nombre) {
			fallo(errors.New("nombre invalido (letras, numeros, _ . -)"))
			return
		}
		if dbBuscar(db, nombre) != nil {
			fallo(errors.New("ya existe ese peer"))
			return
		}
		dias, err := diasValidos(r.FormValue("dias"), 30)
		if err != nil {
			fallo(err)
			return
		}
		ip := ""
		usadas := map[string]bool{}
		for _, l := range lineasDB(db) {
			if p := strings.Split(l, ":"); len(p) >= 2 {
				usadas[p[1]] = true
			}
		}
		for i := 2; i <= 254; i++ {
			candidata := fmt.Sprintf("10.66.0.%d", i)
			if !usadas[candidata] {
				ip = candidata
				break
			}
		}
		if ip == "" {
			fallo(errors.New("sin IPs libres en 10.66.0.0/24"))
			return
		}
		privada, err := s.cfg.run("wg", "genkey")
		if err != nil {
			fallo(errors.New("falta wireguard-tools: instala WireGuard WS primero"))
			return
		}
		privada = strings.TrimSpace(privada)
		publica, err := s.cfg.runStdin(privada+"\n", "wg", "pubkey")
		if err != nil {
			fallo(errors.New("no se pudo generar la llave"))
			return
		}
		publica = strings.TrimSpace(publica)
		if err := s.wgLlavesServidor(); err != nil {
			fallo(err)
			return
		}
		vence := venceEn(dias)
		if err := dbGuardar(db, nombre, fmt.Sprintf("%s:%s:%s:%s:%s", nombre, ip, privada, publica, vence)); err != nil {
			fallo(err)
			return
		}
		s.wgGenerarConf()
		if s.wgInterfazArriba() {
			if _, err := s.cfg.run("wg", "set", "wg-vpnpack", "peer", publica, "allowed-ips", ip+"/32"); err != nil {
				dbBorrar(db, nombre)
				s.wgGenerarConf()
				fallo(errors.New("no se pudo agregar el peer a la interfaz"))
				return
			}
		}
		s.paginaSecreto(w, r, ses, "Config de "+nombre, "/wg", s.wgConfigTexto(nombre, ip, privada, vence))
	case "borrar":
		fila := dbBuscar(db, nombre)
		if fila == nil || len(fila) < 5 {
			fallo(errors.New("no existe"))
			return
		}
		dbBorrar(db, nombre)
		if s.wgInterfazArriba() && fila[3] != "" {
			s.cfg.run("wg", "set", "wg-vpnpack", "peer", fila[3], "remove")
		}
		if strings.TrimSpace(leerArchivo(s.cfg.path("wgws-server.key"))) != "" {
			s.wgGenerarConf()
		}
		redir(w, r, "/wg", "borrado")
	case "renovar":
		fila := dbBuscar(db, nombre)
		if fila == nil || len(fila) < 5 {
			fallo(errors.New("no existe"))
			return
		}
		dias, err := diasValidos(r.FormValue("dias"), 30)
		if err != nil {
			fallo(err)
			return
		}
		dbGuardar(db, nombre, fmt.Sprintf("%s:%s:%s:%s:%s", nombre, fila[1], fila[2], fila[3], extender(fila[4], dias)))
		if strings.TrimSpace(leerArchivo(s.cfg.path("wgws-server.key"))) != "" {
			s.wgGenerarConf()
		}
		if s.wgInterfazArriba() {
			s.cfg.run("wg", "set", "wg-vpnpack", "peer", fila[3], "allowed-ips", fila[1]+"/32")
		}
		redir(w, r, "/wg", "renovado")
	case "enlace":
		fila := dbBuscar(db, nombre)
		if fila == nil || len(fila) < 5 {
			fallo(errors.New("no existe"))
			return
		}
		s.wgLlavesServidor()
		s.paginaSecreto(w, r, ses, "Config de "+nombre, "/wg", s.wgConfigTexto(nombre, fila[1], fila[2], fila[4]))
	case "limpiar":
		for _, l := range lineasDB(db) {
			p := strings.Split(l, ":")
			if len(p) >= 5 && !vigente(p[4]) {
				if s.wgInterfazArriba() && p[3] != "" {
					s.cfg.run("wg", "set", "wg-vpnpack", "peer", p[3], "remove")
				}
				dbBorrar(db, p[0])
			}
		}
		if strings.TrimSpace(leerArchivo(s.cfg.path("wgws-server.key"))) != "" {
			s.wgGenerarConf()
		}
		redir(w, r, "/wg", "limpio")
	default:
		fallo(errors.New("accion desconocida"))
	}
}

// ---------- Protocolos: datos, instalar/desactivar, rotar ----------

type protocolo struct {
	ID         string // clave interna
	Nombre     string
	Unidad     string
	Conf       string                   // archivo .conf/.nginx ("" si no)
	ActivoIdx  int                      // indice del campo activo (-1 = por servicio)
	Secreto    string                   // archivo token/pass ("" si no)
	SecretoID  string                   // etiqueta para /revelar
	Rotar      string                   // accion del script para rotar ("" = directo o no)
	Puerto     func(s *servidor) string // puerto real configurado
	SinToken   string                   // texto si no lleva token ("" si lleva)
	AvisoDes   string                   // que se pierde al desinstalar (confirmacion)
	Datos      func(s *servidor) string
	Formulario func(ses *sesion) string // campos extra de instalar
}

func (s *servidor) protocolos() []protocolo {
	datosRuta := func(conf string) func(*servidor) string {
		return func(s *servidor) string {
			cs := campos(s.cfg.path(conf))
			return "Ruta " + campo(cs, 0, "—") + " · puerto publico " + s.puertoPublico(cs) +
				" · SNI/Host libres"
		}
	}
	puertoRuta := func(conf string) func(*servidor) string {
		return func(s *servidor) string {
			return s.puertoPublico(campos(s.cfg.path(conf)))
		}
	}
	campoRuta := func(defecto string) func(*sesion) string {
		return func(ses *sesion) string {
			return "<div><label>Ruta</label><input name=\"ruta\" value=\"" + defecto + "\"></div>"
		}
	}
	return []protocolo{
		{ID: "frente", Nombre: "Frente 443", Unidad: "vpnpack-frente", Conf: "frente.conf", ActivoIdx: 1,
			Puerto: func(s *servidor) string {
				return campo(campos(s.cfg.path("frente.conf")), 0, "443")
			},
			SinToken: "sin token (SNI/Host libres en la app)",
			AvisoDes: "Se quita el frente TLS 443; si se borra su certificado, al reinstalar el pin sera otro y habra que actualizarlo en V2Ray.",
			Datos: func(s *servidor) string {
				return "Frente TLS unico en el puerto " +
					campo(campos(s.cfg.path("frente.conf")), 0, "443") +
					" · SNI/Host libres en la app"
			},
			Formulario: func(ses *sesion) string { return "" }},
		{ID: "ssl", Nombre: "SSL+Nginx (SSH)", Unidad: "stunnel4", Conf: "ssl.nginx", ActivoIdx: 3,
			Puerto: func(s *servidor) string {
				return campo(campos(s.cfg.path("ssl.nginx")), 0, "443")
			},
			SinToken: "sin token (usuario y contrasena SSH)",
			AvisoDes: "Se borra el certificado de stunnel; los usuarios SSH no se tocan.",
			Datos: func(s *servidor) string {
				cs := campos(s.cfg.path("ssl.nginx"))
				return "Puerto publico " + campo(cs, 0, "443") + " · SSH destino " + campo(cs, 2, "22") + " · SNI libre"
			},
			Formulario: func(ses *sesion) string {
				return "<div><label>Puerto</label><input name=\"puerto\" type=\"number\" value=\"443\"></div>" +
					"<div><label>Puerto SSH destino</label><input name=\"destino\" type=\"number\" value=\"22\"></div>"
			}},
		{ID: "ws", Nombre: "WebSocket", Unidad: "vpnpack-ws", Conf: "ws.nginx", ActivoIdx: 2,
			Secreto: "ws.token", SecretoID: "ws-token", Rotar: "ws-rotar",
			Puerto:   puertoRuta("ws.nginx"),
			AvisoDes: "Se borra su token: al reinstalar se genera uno nuevo y hay que actualizar la app.",
			Datos:    datosRuta("ws.nginx"), Formulario: campoRuta("/ws-ssh")},
		{ID: "v2ray", Nombre: "V2Ray/Xray + Hysteria2", Unidad: "xray", Conf: "", ActivoIdx: -1,
			Puerto: func(s *servidor) string {
				puerto, _, _ := s.nginxV2Ray()
				hyPuerto, _, _, _ := s.hysteriaConf()
				return puerto + " (Hysteria2 " + hyPuerto + "/udp)"
			},
			SinToken: "sin token (UUID/clave por usuario)",
			AvisoDes: "Se borran el binario Xray, su config, el sitio Nginx y la clave Salamander; los usuarios se conservan.",
			Datos: func(s *servidor) string {
				puerto, dominio, tls := s.nginxV2Ray()
				hyPuerto, hyActivo, hyObfs, _ := s.hysteriaConf()
				txt := "Publico :" + puerto + " /vless /vmess · dominio " + dominio +
					" · TLS " + map[bool]string{true: "si", false: "no"}[tls] +
					" · Hysteria2 UDP :" + hyPuerto + " " +
					map[bool]string{true: "activo", false: "desactivado"}[hyActivo]
				if hyObfs != "-" {
					txt += " · Salamander (ver en V2Ray)"
				}
				return txt
			},
			Formulario: func(ses *sesion) string {
				return "<div><label>Dominio (vacio = sin TLS, puerto 80)</label><input name=\"dominio\"></div>" +
					"<div><label>Correo Let's Encrypt (si hay dominio)</label><input name=\"correo\"></div>"
			}},
		{ID: "meek", Nombre: "MEEKTLS", Unidad: "vpnpack-meektls", Conf: "meektls.nginx", ActivoIdx: 2,
			Secreto: "meek.token", SecretoID: "meek-token", Rotar: "meek-rotar",
			Puerto:   puertoRuta("meektls.nginx"),
			AvisoDes: "Se borran su token y su certificado: al reinstalar se generan nuevos y hay que actualizar la app.",
			Datos:    datosRuta("meektls.nginx"), Formulario: campoRuta("/meektls")},
		{ID: "xh2", Nombre: "XH2", Unidad: "vpnpack-h2", Conf: "xh2.nginx", ActivoIdx: 2,
			Secreto: "h2.token", SecretoID: "xh2-token", Rotar: "xh2-rotar",
			Puerto:   puertoRuta("xh2.nginx"),
			AvisoDes: "Se borran su token y su certificado: al reinstalar se generan nuevos y hay que actualizar la app.",
			Datos:    datosRuta("xh2.nginx"), Formulario: campoRuta("/xh2")},
		{ID: "xless", Nombre: "XLESS", Unidad: "vpnpack-xless", Conf: "xless.nginx", ActivoIdx: 2,
			Puerto: func(s *servidor) string {
				cs := campos(s.cfg.path("xless.nginx"))
				return s.puertoPublico(cs) + " (TLS directo " + campo(cs, 4, "8446") + ")"
			},
			SinToken: "sin token (UUID por usuario)",
			AvisoDes: "Se borra su certificado; los usuarios XLESS se conservan.",
			Datos: func(s *servidor) string {
				cs := campos(s.cfg.path("xless.nginx"))
				return "Ruta " + campo(cs, 0, "/xless") + " · puerto publico " + s.puertoPublico(cs) +
					" · TLS directo " + campo(cs, 4, "8446")
			},
			Formulario: func(ses *sesion) string {
				return "<div><label>Ruta</label><input name=\"ruta\" value=\"/xless\"></div>" +
					"<div><label>Puerto TLS directo (0 = apagado)</label><input name=\"tls\" type=\"number\" value=\"8446\"></div>"
			}},
		{ID: "wgws", Nombre: "WireGuard WS", Unidad: "vpnpack-wgws", Conf: "wgws.nginx", ActivoIdx: 2,
			Secreto: "wgws.token", SecretoID: "wgws-token", Rotar: "wgws-rotar",
			Puerto:   puertoRuta("wgws.nginx"),
			AvisoDes: "Se borran su token, su certificado y la interfaz WireGuard; los peers y las llaves del servidor se conservan.",
			Datos: func(s *servidor) string {
				cs := campos(s.cfg.path("wgws.nginx"))
				return "Ruta " + campo(cs, 0, "/wg") + " · puerto publico " + s.puertoPublico(cs) +
					" · WG UDP local " + campo(cs, 4, "51820")
			},
			Formulario: func(ses *sesion) string {
				return "<div><label>Ruta</label><input name=\"ruta\" value=\"/wg\"></div>" +
					"<div><label>Puerto UDP local WG</label><input name=\"wg\" type=\"number\" value=\"51820\"></div>"
			}},
		{ID: "tcp", Nombre: "XTCP", Unidad: "vpnpack-tcp", Conf: "tcp.conf", ActivoIdx: 1,
			Secreto: "tcp.pass", SecretoID: "xtcp-pass",
			Puerto: func(s *servidor) string {
				return campo(campos(s.cfg.path("tcp.conf")), 0, "8080,90")
			},
			AvisoDes: "Se borra su contrasena: al reinstalar se genera una nueva y hay que actualizar la app.",
			Datos: func(s *servidor) string {
				return "Puertos " + campo(campos(s.cfg.path("tcp.conf")), 0, "8080,90") + " · solo contrasena"
			},
			Formulario: func(ses *sesion) string {
				return "<div><label>Puertos (coma)</label><input name=\"puertos\" value=\"8080,90\"></div>"
			}},
		{ID: "udp", Nombre: "XUDP", Unidad: "vpnpack-udp", Conf: "udp.conf", ActivoIdx: 1,
			Secreto: "udp.pass", SecretoID: "xudp-pass",
			Puerto: func(s *servidor) string {
				return campo(campos(s.cfg.path("udp.conf")), 0, "443") + "/udp"
			},
			AvisoDes: "Se borra su contrasena: al reinstalar se genera una nueva y hay que actualizar la app.",
			Datos: func(s *servidor) string {
				return "Puerto UDP " + campo(campos(s.cfg.path("udp.conf")), 0, "443") + " · solo contrasena"
			},
			Formulario: func(ses *sesion) string {
				return "<div><label>Puerto UDP</label><input name=\"puertos\" value=\"443\"></div>"
			}},
		{ID: "dns", Nombre: "XDNS", Unidad: "vpnpack-dns", Conf: "dns.conf", ActivoIdx: 1,
			Secreto: "dns.pass", SecretoID: "xdns-pass",
			Puerto:   func(s *servidor) string { return "53/udp" },
			AvisoDes: "Se borran su contrasena y el dominio NS guardado: al reinstalar hay que ponerlos de nuevo.",
			Datos: func(s *servidor) string {
				return "Dominio NS " + campo(campos(s.cfg.path("dns.conf")), 0, "sin dominio") + " · UDP 53"
			},
			Formulario: func(ses *sesion) string {
				return "<div><label>Dominio NS (obligatorio)</label><input name=\"dominio\" placeholder=\"t.tudominio.com\"></div>"
			}},
	}
}

func (s *servidor) hProtocolos(w http.ResponseWriter, r *http.Request) {
	ses := s.auth(w, r)
	if ses == nil {
		return
	}
	if r.Method == http.MethodPost {
		s.accionProtocolo(w, r, ses)
		return
	}
	var b strings.Builder
	b.WriteString("<div class=\"aviso\">Instalar/desactivar usa las mismas funciones del menu " +
		"vpnpack, en segundo plano y con los valores del formulario (o los guardados). " +
		"SlowDNS y ajustes finos (dominio/certbot ya emitido, rutas guardadas) tambien estan en el menu vpnpack.</div>")
	for _, p := range s.protocolos() {
		activo := s.servicioActivo(p.Unidad)
		if p.Conf != "" && p.ActivoIdx >= 0 {
			activo = activo && campo(campos(s.cfg.path(p.Conf)), p.ActivoIdx, "0") == "1"
		}
		estado := "<span class=\"off\">● OFF</span>"
		if activo {
			estado = "<span class=\"on\">● ON</span>"
		}
		b.WriteString("<div class=\"card\"><h2>" + esc(p.Nombre) + " " + estado + "</h2>" +
			"<p class=\"muted\">" + esc(p.Datos(s)) + "</p>")
		b.WriteString("<p>Puerto: <b>" + esc(p.Puerto(s)) + "</b></p>")
		if p.Secreto != "" {
			b.WriteString("<p>Token/clave: " + tokenVisibleHTML(s.leerSecreto(p.Secreto)) + "</p>")
		} else if p.ID == "frente" {
			b.WriteString("<p>Token: <span class=\"muted\">" + esc(p.SinToken) + "</span></p>" +
				"<p>Pin del certificado (SHA-256) para V2Ray con SNI libre: " +
				pinVisibleHTML(s.frentePin()) + "</p>" +
				"<p class=\"muted\">En la app va en V2Ray, «Certificado fijado (SHA-256)»; " +
				"con el frente activo el enlace VLESS/VMess generado ya lo lleva (pcs). " +
				"Los demas protocolos no verifican el certificado.</p>")
		} else if p.ID == "v2ray" {
			_, _, hyObfs, _ := s.hysteriaConf()
			b.WriteString("<p>Token: <span class=\"muted\">" + esc(p.SinToken) + "</span>")
			if hyObfs != "-" && hyObfs != "" {
				b.WriteString(" · Salamander: " + tokenVisibleHTML(hyObfs))
			}
			b.WriteString("</p>")
		} else {
			b.WriteString("<p>Token: <span class=\"muted\">" + esc(p.SinToken) + "</span></p>")
		}
		b.WriteString("<form method=\"post\" action=\"/protocolos\">" + csrfCampo(ses) +
			"<input type=\"hidden\" name=\"proto\" value=\"" + p.ID + "\">" +
			"<div class=\"fila\">" + p.Formulario(ses) + "</div>" +
			"<button name=\"accion\" value=\"instalar\">Instalar</button> " +
			"<button class=\"suave\" name=\"accion\" value=\"desactivar\">Desactivar</button> " +
			"<button class=\"peligro\" name=\"accion\" value=\"desinstalar\" " +
			"onclick=\"return confirm('Desinstalar " + esc(p.Nombre) +
			"? Quita su servicio y su configuracion. " + esc(p.AvisoDes) +
			" No se tocan los usuarios de otros protocolos.')\">Desinstalar</button>")
		if p.Secreto != "" {
			b.WriteString(" <button class=\"suave\" name=\"accion\" value=\"rotar\" " +
				"onsubmit=\"return confirm('Rotar? El anterior deja de servir')\">Rotar token/clave</button>")
		}
		b.WriteString("</form></div>")
	}
	b.WriteString("<div class=\"card\"><h2>SlowDNS</h2><p class=\"muted\">Necesita dominio con " +
		"registro NS y usa UDP 53 (choca con XDNS). Se instala desde el menu vpnpack.</p></div>")
	s.pagina(w, r, ses, "Protocolos", "/protocolos", b.String())
}

// respuestasAccion valida el formulario y arma stdin/arg para
// vpnpack --accion. Nunca se interpola en shell.
func respuestasAccion(p protocolo, accion string, r *http.Request) (arg, stdin string, err error) {
	if accion == "desactivar" {
		return "", "", nil
	}
	if accion == "desinstalar" {
		// La confirmacion ya se pidio en el navegador.
		return "", "s\n", nil
	}
	if accion == "rotar" {
		return "", "s\n", nil
	}
	// instalar
	switch p.ID {
	case "frente":
		// Sin campos: puerto 443 fijo y SNI/Host libres del
		// lado de la app; el script no necesita respuestas.
		return "", "", nil
	case "ssl":
		puerto, e := puertoValido(r.FormValue("puerto"))
		if e != nil {
			return "", "", e
		}
		destino, e := puertoValido(r.FormValue("destino"))
		if e != nil {
			return "", "", e
		}
		return "", fmt.Sprintf("%d\n%d\n", puerto, destino), nil
	case "ws", "meek", "xh2":
		ruta := strings.TrimSpace(r.FormValue("ruta"))
		if ruta != "" && !reRuta.MatchString(ruta) {
			return "", "", errors.New("ruta invalida")
		}
		return "", ruta + "\n", nil
	case "xless":
		ruta := strings.TrimSpace(r.FormValue("ruta"))
		if ruta != "" && !reRuta.MatchString(ruta) {
			return "", "", errors.New("ruta invalida")
		}
		tls := strings.TrimSpace(r.FormValue("tls"))
		if tls != "" {
			if _, e := puertoValido(tls); e != nil && tls != "0" {
				return "", "", e
			}
		}
		return "", ruta + "\n" + tls + "\n", nil
	case "wgws":
		ruta := strings.TrimSpace(r.FormValue("ruta"))
		if ruta != "" && !reRuta.MatchString(ruta) {
			return "", "", errors.New("ruta invalida")
		}
		wg := strings.TrimSpace(r.FormValue("wg"))
		if wg != "" {
			if _, e := puertoValido(wg); e != nil {
				return "", "", e
			}
		}
		return "", ruta + "\n" + wg + "\n", nil
	case "tcp", "udp":
		puertos := strings.TrimSpace(r.FormValue("puertos"))
		if !rePuertos.MatchString(puertos) {
			return "", "", errors.New("puertos invalidos (ej. 8080,90)")
		}
		for _, x := range strings.Split(puertos, ",") {
			if _, e := puertoValido(x); e != nil {
				return "", "", e
			}
		}
		return puertos, "", nil
	case "dns":
		dominio := strings.TrimSpace(r.FormValue("dominio"))
		if !reDominio.MatchString(dominio) {
			return "", "", errors.New("XDNS necesita un dominio NS valido")
		}
		return dominio, "", nil
	case "v2ray":
		dominio := strings.TrimSpace(r.FormValue("dominio"))
		correo := strings.TrimSpace(r.FormValue("correo"))
		if dominio != "" && !reDominio.MatchString(dominio) {
			return "", "", errors.New("dominio invalido")
		}
		if correo != "" && !reCorreo.MatchString(correo) {
			return "", "", errors.New("correo invalido")
		}
		// Orden de prompts de v2ray_instalar: dominio, TLS s/n (si hay
		// dominio), puerto (vacio = defecto), correo, seguir sin TLS.
		stdin = dominio + "\n"
		if dominio != "" {
			stdin += "s\n"
		}
		stdin += "\n" + correo + "\nn\n"
		return "", stdin, nil
	}
	return "", "", errors.New("protocolo desconocido")
}

func (s *servidor) accionProtocolo(w http.ResponseWriter, r *http.Request, ses *sesion) {
	id := r.FormValue("proto")
	accion := r.FormValue("accion")
	var p *protocolo
	for _, cand := range s.protocolos() {
		if cand.ID == id {
			c := cand
			p = &c
			break
		}
	}
	if p == nil || (accion != "instalar" && accion != "desactivar" && accion != "desinstalar" && accion != "rotar") ||
		(accion == "rotar" && p.Secreto == "") {
		// Sin token no hay rotar: no se inventan acciones del
		// script tipo frente-rotar o ssl-rotar.
		redirErr(w, r, "/protocolos", errors.New("accion desconocida"))
		return
	}
	// Rotar clave directa de XTCP/XUDP/XDNS: archivo + reinicio.
	if accion == "rotar" && p.Rotar == "" && p.Secreto != "" {
		muGlobal.Lock()
		defer muGlobal.Unlock()
		if err := escribirAtomico(s.cfg.path(p.Secreto), tokenAleatorio(16)+"\n", 0o600); err != nil {
			redirErr(w, r, "/protocolos", err)
			return
		}
		if s.servicioActivo(p.Unidad) {
			s.cfg.run("systemctl", "restart", p.Unidad)
		}
		log.Printf("clave rotada: %s", p.ID)
		redir(w, r, "/protocolos", "token")
		return
	}
	arg, stdin, err := respuestasAccion(*p, accion, r)
	if err != nil {
		redirErr(w, r, "/protocolos", err)
		return
	}
	nombreAccion := p.ID + "-" + accion
	if accion == "rotar" {
		nombreAccion = p.Rotar
	}
	job, err := s.lanzarTrabajo(nombreAccion, arg, stdin)
	if err != nil {
		redirErr(w, r, "/protocolos", err)
		return
	}
	http.Redirect(w, r, "/trabajo?id="+job.ID, http.StatusSeeOther)
}

// ---------- Trabajos en segundo plano (acciones del script) ----------

var reANSI = regexp.MustCompile("\x1b\\[[0-9;]*m")

// redactar quita de la salida tokens/claves/credenciales conocidas.
func (s *servidor) redactar(salida string) string {
	salida = reANSI.ReplaceAllString(salida, "")
	var secretos []string
	for _, f := range []string{"ws.token", "meek.token", "h2.token", "wgws.token",
		"tcp.pass", "udp.pass", "dns.pass"} {
		if v := strings.TrimSpace(leerArchivo(s.cfg.path(f))); len(v) >= 8 {
			secretos = append(secretos, v)
		}
	}
	for _, db := range []string{"v2ray.db", "xless.db", "wgws-peers.db"} {
		for _, l := range lineasDB(s.cfg.path(db)) {
			for _, parte := range strings.Split(l, ":") {
				if len(parte) >= 12 {
					secretos = append(secretos, parte)
				}
			}
		}
	}
	if obfs := campo(campos(s.cfg.path("v2ray.hysteria")), 2, "-"); len(obfs) >= 8 {
		secretos = append(secretos, obfs)
	}
	for _, sec := range secretos {
		salida = strings.ReplaceAll(salida, sec, "********")
	}
	if len(salida) > 64<<10 {
		salida = salida[len(salida)-(64<<10):]
	}
	return salida
}

func (s *servidor) lanzarTrabajo(accion, arg, stdin string) (*trabajo, error) {
	s.mu.Lock()
	if s.jobActivo {
		s.mu.Unlock()
		return nil, errors.New("ya hay una accion en curso; espera a que termine")
	}
	s.jobActivo = true
	job := &trabajo{ID: tokenAleatorio(8), Accion: accion, Estado: "corriendo", Inicio: time.Now()}
	s.trabajos[job.ID] = job
	s.mu.Unlock()
	log.Printf("accion iniciada: %s", accion)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
		defer cancel()
		args := []string{"--accion", accion}
		if arg != "" {
			args = append(args, arg)
		}
		cmd := exec.CommandContext(ctx, s.cfg.PanelBin, args...)
		cmd.Stdin = strings.NewReader(stdin + strings.Repeat("\n", 20))
		cmd.Env = append(os.Environ(), "VPNPACK_SIN_PAUSA=1")
		salida, err := cmd.CombinedOutput()
		s.mu.Lock()
		job.Salida = s.redactar(string(salida))
		job.Fin = time.Now()
		// Muchas funciones del menu devuelven 0 tambien en error
		// (terminan en pausa/return): se revisa la salida.
		salidaMin := strings.ToLower(job.Salida)
		falloTexto := false
		for _, marca := range []string{"no se pudo", "no se instalo", "no arranco",
			"cancelado", "invalido", "invalida", "revirtiendo", "se revirtio",
			"falta /opt/vpnpack", "no valido", "sin cambios"} {
			if strings.Contains(salidaMin, marca) {
				falloTexto = true
				break
			}
		}
		if err != nil || falloTexto {
			job.Estado = "error"
			job.Salida += "\n[revisa el registro y el estado en Protocolos]"
		} else {
			job.Estado = "listo"
		}
		s.jobActivo = false
		s.mu.Unlock()
		log.Printf("accion terminada: %s (%s)", accion, job.Estado)
	}()
	return job, nil
}

func (s *servidor) hTrabajo(w http.ResponseWriter, r *http.Request) {
	ses := s.auth(w, r)
	if ses == nil {
		return
	}
	s.mu.Lock()
	job := s.trabajos[r.URL.Query().Get("id")]
	var copia trabajo
	if job != nil {
		copia = *job
	}
	s.mu.Unlock()
	if job == nil {
		redirErr(w, r, "/protocolos", errors.New("trabajo no encontrado (pudo reiniciarse el panel)"))
		return
	}
	refresh := ""
	if copia.Estado == "corriendo" {
		refresh = "<meta http-equiv=\"refresh\" content=\"3\">"
	}
	cuerpo := refresh + "<div class=\"card\"><h2>Accion: " + esc(copia.Accion) + "</h2>" +
		"<p>Estado: <b>" + esc(copia.Estado) + "</b></p>" +
		"<pre>" + esc(copia.Salida) + "</pre>" +
		"<a class=\"btn\" href=\"/protocolos\">Volver a Protocolos</a></div>" +
		"<p class=\"muted\">El registro va sin tokens, claves ni enlaces.</p>"
	s.pagina(w, r, ses, "Accion", "/protocolos", cuerpo)
}

// ---------- Revelar secreto (solo tras login, POST+CSRF) ----------

func (s *servidor) hRevelar(w http.ResponseWriter, r *http.Request) {
	ses := s.auth(w, r)
	if ses == nil {
		return
	}
	archivos := map[string]string{
		"ws-token": "ws.token", "meek-token": "meek.token", "xh2-token": "h2.token",
		"wgws-token": "wgws.token", "xtcp-pass": "tcp.pass", "xudp-pass": "udp.pass",
		"xdns-pass": "dns.pass",
	}
	que := r.FormValue("que")
	if que == "salamander" {
		_, _, obfs, _ := s.hysteriaConf()
		s.paginaSecreto(w, r, ses, "Clave Salamander", "/v2ray", obfs)
		return
	}
	archivo, ok := archivos[que]
	if !ok {
		redirErr(w, r, "/protocolos", errors.New("secreto desconocido"))
		return
	}
	valor := strings.TrimSpace(leerArchivo(s.cfg.path(archivo)))
	if valor == "" {
		redirErr(w, r, "/protocolos", errors.New("aun no se genera; instala el protocolo"))
		return
	}
	s.paginaSecreto(w, r, ses, "Token / clave", "/protocolos", valor)
}

// ---------- Herramientas: puertos/firewall, banner, CheckUser ----------

func (s *servidor) hHerramientas(w http.ResponseWriter, r *http.Request) {
	ses := s.auth(w, r)
	if ses == nil {
		return
	}
	if r.Method == http.MethodPost {
		s.accionHerramienta(w, r, ses)
		return
	}
	var b strings.Builder
	// Puertos / firewall
	b.WriteString("<div class=\"card\"><h2>Puertos en escucha</h2>")
	if salida, err := s.cfg.run("ss", "-tulnp"); err == nil {
		if len(salida) > 8000 {
			salida = salida[:8000]
		}
		b.WriteString("<pre>" + esc(salida) + "</pre>")
	} else {
		b.WriteString("<p class=\"muted\">ss no disponible.</p>")
	}
	if salida, err := s.cfg.run("ufw", "status"); err == nil {
		b.WriteString("<h3>Firewall (ufw)</h3><pre>" + esc(salida) + "</pre>")
	} else {
		b.WriteString("<p class=\"muted\">ufw no instalado o inactivo. Recuerda tambien el firewall de tu proveedor (AWS, etc.).</p>")
	}
	b.WriteString("<form method=\"post\" action=\"/herramientas\">" + csrfCampo(ses) +
		"<input type=\"hidden\" name=\"accion\" value=\"abrir-puerto\"><div class=\"fila\">" +
		"<div><label>Puerto</label><input name=\"puerto\" type=\"number\" min=\"1\" max=\"65535\" required></div>" +
		"<div><label>Protocolo</label><select name=\"proto\"><option>tcp</option><option>udp</option></select></div>" +
		"</div><button>Abrir en ufw</button></form></div>")
	// Banner SSH
	banner := leerArchivo(s.cfg.BannerTxt)
	activado := strings.Contains(leerArchivo(s.cfg.BannerConf), "Banner "+s.cfg.BannerTxt)
	b.WriteString("<div class=\"card\"><h2>Banner SSH</h2><p class=\"muted\">" +
		map[bool]string{true: "<span class=\"on\">activado</span>", false: "<span class=\"off\">no activado</span>"}[activado] +
		" · mensaje antes de pedir la contraseña</p>" +
		"<form method=\"post\" action=\"/herramientas\">" + csrfCampo(ses) +
		"<input type=\"hidden\" name=\"accion\" value=\"banner-guardar\">" +
		"<textarea name=\"banner\" rows=\"6\" maxlength=\"4000\">" + esc(banner) + "</textarea>" +
		"<button>Guardar banner</button></form> " +
		"<form class=\"inline\" method=\"post\" action=\"/herramientas\" onsubmit=\"return confirm('Quitar banner?')\">" + csrfCampo(ses) +
		"<input type=\"hidden\" name=\"accion\" value=\"banner-quitar\">" +
		"<button class=\"peligro\">Quitar banner</button></form></div>")
	// CheckUser
	cu := campos(s.cfg.path("checkuser.conf"))
	cuActivo := s.servicioActivo("vpnpack-checkuser") && campo(cu, 1, "0") == "1"
	b.WriteString("<div class=\"card\"><h2>CheckUser</h2><p class=\"muted\">HTTPS :" +
		esc(campo(cu, 0, "8443")) + " · vigencia de usuarios para la app · " +
		map[bool]string{true: "<span class=\"on\">● ON</span>", false: "<span class=\"off\">● OFF</span>"}[cuActivo] +
		"</p><form method=\"post\" action=\"/herramientas\">" + csrfCampo(ses) +
		"<button name=\"accion\" value=\"checkuser-instalar\">Instalar / activar</button> " +
		"<button class=\"suave\" name=\"accion\" value=\"checkuser-desactivar\">Desactivar</button></form></div>")
	// Fail2ban y resto
	f2b := s.servicioActivo("fail2ban")
	b.WriteString("<div class=\"card\"><h2>Mas herramientas</h2><p class=\"muted\">Fail2ban: " +
		map[bool]string{true: "<span class=\"on\">● ON</span>", false: "<span class=\"off\">● OFF</span>"}[f2b] +
		". Prueba de velocidad, bot de Telegram, Fail2ban, actualizar script y desinstalar panel " +
		"se hacen desde el menu vpnpack (terminal).</p></div>")
	s.pagina(w, r, ses, "Herramientas", "/herramientas", b.String())
}

func (s *servidor) bannerAplicar(nuevo *string) error {
	// Respaldo y reversión si sshd -t rechaza (igual que el script).
	respaldoTxt := leerArchivo(s.cfg.BannerTxt)
	respaldoConf := leerArchivo(s.cfg.BannerConf)
	habiaTxt := respaldoTxt != ""
	habiaConf := respaldoConf != ""
	revertir := func() {
		if habiaTxt {
			escribirAtomico(s.cfg.BannerTxt, respaldoTxt, 0o644)
		} else {
			os.Remove(s.cfg.BannerTxt)
		}
		if habiaConf {
			escribirAtomico(s.cfg.BannerConf, respaldoConf, 0o644)
		} else {
			os.Remove(s.cfg.BannerConf)
		}
	}
	if nuevo == nil {
		os.Remove(s.cfg.BannerTxt)
		os.Remove(s.cfg.BannerConf)
	} else {
		if err := escribirAtomico(s.cfg.BannerTxt, *nuevo, 0o644); err != nil {
			return err
		}
		conf := "# Banner SSH de VPNPACK (no editar a mano: usa el panel)\nBanner " + s.cfg.BannerTxt + "\n"
		if err := escribirAtomico(s.cfg.BannerConf, conf, 0o644); err != nil {
			revertir()
			return err
		}
	}
	if _, err := s.cfg.run("sshd", "-t"); err != nil {
		revertir()
		return errors.New("sshd -t no valido; banner anterior conservado")
	}
	for _, args := range [][]string{{"reload", "ssh"}, {"reload", "sshd"}} {
		if _, err := s.cfg.run("systemctl", args...); err == nil {
			return nil
		}
	}
	if _, err := s.cfg.run("service", "ssh", "reload"); err == nil {
		return nil
	}
	return errors.New("config valida, pero no pude recargar SSH; recarga manual: systemctl reload ssh")
}

func (s *servidor) accionHerramienta(w http.ResponseWriter, r *http.Request, ses *sesion) {
	switch r.FormValue("accion") {
	case "abrir-puerto":
		puerto, err := puertoValido(r.FormValue("puerto"))
		proto := r.FormValue("proto")
		if err != nil || (proto != "tcp" && proto != "udp") {
			redirErr(w, r, "/herramientas", errors.New("puerto o protocolo invalido"))
			return
		}
		if _, err := s.cfg.run("ufw", "allow", fmt.Sprintf("%d/%s", puerto, proto)); err != nil {
			redirErr(w, r, "/herramientas", errors.New("ufw no disponible o fallo al abrir"))
			return
		}
		redir(w, r, "/herramientas", "puerto")
	case "banner-guardar":
		muGlobal.Lock()
		defer muGlobal.Unlock()
		texto := strings.ReplaceAll(r.FormValue("banner"), "\r\n", "\n")
		if strings.TrimSpace(texto) == "" || len(texto) > 4000 {
			redirErr(w, r, "/herramientas", errors.New("banner vacio o demasiado largo"))
			return
		}
		if !strings.HasSuffix(texto, "\n") {
			texto += "\n"
		}
		if err := s.bannerAplicar(&texto); err != nil {
			redirErr(w, r, "/herramientas", err)
			return
		}
		redir(w, r, "/herramientas", "banner")
	case "banner-quitar":
		muGlobal.Lock()
		defer muGlobal.Unlock()
		if err := s.bannerAplicar(nil); err != nil {
			redirErr(w, r, "/herramientas", err)
			return
		}
		redir(w, r, "/herramientas", "ok")
	case "checkuser-instalar", "checkuser-desactivar":
		job, err := s.lanzarTrabajo(r.FormValue("accion"), "", "")
		if err != nil {
			redirErr(w, r, "/herramientas", err)
			return
		}
		http.Redirect(w, r, "/trabajo?id="+job.ID, http.StatusSeeOther)
	default:
		redirErr(w, r, "/herramientas", errors.New("accion desconocida"))
	}
}

// ---------- Rutas y main ----------

func (s *servidor) rutas() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/login", s.hLogin)
	mux.HandleFunc("/logout", s.hLogout)
	mux.HandleFunc("/", s.hDashboard)
	mux.HandleFunc("/ssh", s.hSSH)
	mux.HandleFunc("/v2ray", s.hV2Ray)
	mux.HandleFunc("/xless", s.hXless)
	mux.HandleFunc("/wg", s.hWG)
	mux.HandleFunc("/protocolos", s.hProtocolos)
	mux.HandleFunc("/herramientas", s.hHerramientas)
	mux.HandleFunc("/trabajo", s.hTrabajo)
	mux.HandleFunc("/revelar", s.hRevelar)
	return mux
}

func main() {
	log.SetFlags(log.LstdFlags)
	if len(os.Args) > 1 && os.Args[1] == "set-admin" {
		fs := flag.NewFlagSet("set-admin", flag.ExitOnError)
		conf := fs.String("conf", "/etc/vpnpack", "directorio de configuracion")
		usuario := fs.String("user", "admin", "usuario administrador")
		fs.Parse(os.Args[2:])
		clave := os.Getenv("VPNPACK_WEB_PASS")
		if clave == "" {
			fmt.Fprintln(os.Stderr, "falta VPNPACK_WEB_PASS en el entorno")
			os.Exit(2)
		}
		if err := guardarAdmin(*conf, *usuario, clave); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
		fmt.Println("Acceso del panel web guardado para", *usuario)
		return
	}
	cfg := defaultConfig()
	flag.StringVar(&cfg.Conf, "conf", cfg.Conf, "directorio de configuracion")
	flag.StringVar(&cfg.Addr, "addr", cfg.Addr, "direccion de escucha")
	flag.IntVar(&cfg.Port, "port", cfg.Port, "puerto HTTPS")
	flag.Parse()
	if cfg.Port < 1 || cfg.Port > 65535 {
		log.Fatalf("puerto invalido: %d", cfg.Port)
	}
	cfg.BannerTxt = filepath.Join(cfg.Conf, "banner.txt")
	if err := os.MkdirAll(cfg.Conf, 0o755); err != nil {
		log.Fatal(err)
	}
	crt, key, err := asegurarCertificado(cfg.Conf)
	if err != nil {
		log.Fatalf("certificado: %v", err)
	}
	s := nuevoServidor(cfg)
	srv := &http.Server{
		Addr:         net.JoinHostPort(cfg.Addr, strconv.Itoa(cfg.Port)),
		Handler:      s.rutas(),
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 60 * time.Second,
		IdleTimeout:  120 * time.Second,
		TLSConfig:    &tls.Config{MinVersion: tls.VersionTLS12},
	}
	log.Printf("panel web VPNPACK en https://%s (certificado autofirmado)", srv.Addr)
	log.Fatal(srv.ListenAndServeTLS(crt, key))
}

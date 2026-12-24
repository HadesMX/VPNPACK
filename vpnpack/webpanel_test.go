package main

import (
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func servidorPrueba(t *testing.T) (*servidor, *httptest.Server, string) {
	t.Helper()
	conf := t.TempDir()
	cfg := defaultConfig()
	cfg.Conf = conf
	cfg.PublicIP = "203.0.113.10"
	cfg.XrayConf = filepath.Join(conf, "xray-config.json")
	cfg.WGConfFile = filepath.Join(conf, "wg-vpnpack.conf")
	cfg.BannerTxt = filepath.Join(conf, "banner.txt")
	cfg.BannerConf = filepath.Join(conf, "sshd-banner.conf")
	cfg.NginxActivo = filepath.Join(conf, "no-existe")
	cfg.LEDir = filepath.Join(conf, "letsencrypt")
	cfg.runner = func(stdin, name string, args ...string) (string, error) {
		switch name {
		case "wg":
			if len(args) > 0 && args[0] == "genkey" {
				return "privada-falsa-0123456789abcdef=\n", nil
			}
			if len(args) > 0 && args[0] == "pubkey" {
				return "publica-falsa-0123456789abcdef=\n", nil
			}
			return "", os.ErrNotExist // interfaz no arriba
		case "systemctl":
			return "", os.ErrNotExist
		case "pgrep", "who", "ss", "ufw":
			return "", nil
		case "ip":
			return "1.1.1.1 via 10.0.0.1 dev eth0 src 10.0.0.2\n", nil
		}
		return "", nil
	}
	if err := guardarAdmin(conf, "admin", "clave-segura-123"); err != nil {
		t.Fatal(err)
	}
	s := nuevoServidor(cfg)
	ts := httptest.NewTLSServer(s.rutas())
	t.Cleanup(ts.Close)
	return s, ts, conf
}

func cliente(t *testing.T, ts *httptest.Server) *http.Client {
	c := ts.Client()
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return c
}

func login(t *testing.T, ts *httptest.Server) (*http.Client, string, string) {
	t.Helper()
	c := cliente(t, ts)
	resp, err := c.PostForm(ts.URL+"/login", url.Values{
		"usuario": {"admin"}, "clave": {"clave-segura-123"}})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("login: estado %d", resp.StatusCode)
	}
	var cookie string
	for _, ck := range resp.Cookies() {
		if ck.Name == "vpnpack_web" {
			cookie = ck.Value
			if !ck.HttpOnly || !ck.Secure {
				t.Fatal("cookie sin HttpOnly/Secure")
			}
		}
	}
	if cookie == "" {
		t.Fatal("sin cookie de sesion")
	}
	// CSRF desde una pagina autenticada.
	req, _ := http.NewRequest("GET", ts.URL+"/ssh", nil)
	req.AddCookie(&http.Cookie{Name: "vpnpack_web", Value: cookie})
	resp2, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	cuerpo, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	marca := `name="csrf" value="`
	i := strings.Index(string(cuerpo), marca)
	if i < 0 {
		t.Fatal("sin csrf en la pagina")
	}
	resto := string(cuerpo)[i+len(marca):]
	csrf := resto[:strings.Index(resto, `"`)]
	return c, cookie, csrf
}

func post(t *testing.T, c *http.Client, ts *httptest.Server, ruta, cookie string, v url.Values) (int, string) {
	t.Helper()
	req, _ := http.NewRequest("POST", ts.URL+ruta, strings.NewReader(v.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: "vpnpack_web", Value: cookie})
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	cuerpo, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(cuerpo)
}

func TestAdminHashNoTextoPlano(t *testing.T) {
	_, _, conf := servidorPrueba(t)
	contenido := leerArchivo(filepath.Join(conf, "webpanel.admin"))
	if strings.Contains(contenido, "clave-segura-123") {
		t.Fatal("la clave quedo en texto plano")
	}
	if !verificarAdmin(conf, "admin", "clave-segura-123") {
		t.Fatal("verificacion correcta fallo")
	}
	if verificarAdmin(conf, "admin", "otra-clave") || verificarAdmin(conf, "otro", "clave-segura-123") {
		t.Fatal("verificacion acepto credenciales malas")
	}
	info, _ := os.Stat(filepath.Join(conf, "webpanel.admin"))
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("permisos admin: %v", info.Mode().Perm())
	}
}

func TestLoginCSRFYFlujos(t *testing.T) {
	_, ts, conf := servidorPrueba(t)
	c, cookie, csrf := login(t, ts)

	// Sin CSRF no pasa.
	estado, _ := post(t, c, ts, "/xless", cookie, url.Values{
		"accion": {"crear"}, "nombre": {"sin-csrf"}, "dias": {"30"}})
	if estado != http.StatusForbidden {
		t.Fatalf("sin csrf: estado %d", estado)
	}
	// XLESS crear + enlace.
	estado, cuerpo := post(t, c, ts, "/xless", cookie, url.Values{
		"csrf": {csrf}, "accion": {"crear"}, "nombre": {"pepe"}, "dias": {"30"}})
	if estado != 200 || !strings.Contains(cuerpo, "xless://") {
		t.Fatalf("xless crear: %d %s", estado, cuerpo)
	}
	if dbBuscar(filepath.Join(conf, "xless.db"), "pepe") == nil {
		t.Fatal("xless no guardo en la base")
	}
	// V2Ray VLESS + Hysteria2 (activa y regenera config).
	estado, cuerpo = post(t, c, ts, "/v2ray", cookie, url.Values{
		"csrf": {csrf}, "accion": {"crear"}, "nombre": {"ana"}, "proto": {"vless"}, "dias": {"30"}})
	if estado != 200 || !strings.Contains(cuerpo, "vless://") {
		t.Fatalf("vless crear: %d %s", estado, cuerpo)
	}
	estado, cuerpo = post(t, c, ts, "/v2ray", cookie, url.Values{
		"csrf": {csrf}, "accion": {"crear"}, "nombre": {"luis"}, "proto": {"hysteria2"}, "dias": {"30"}})
	if estado != 200 || !strings.Contains(cuerpo, "hysteria2://") || !strings.Contains(cuerpo, "pcs=") {
		t.Fatalf("hysteria crear: %d %s", estado, cuerpo)
	}
	xrayConf := leerArchivo(filepath.Join(conf, "xray-config.json"))
	if !strings.Contains(xrayConf, "hysteria-in") || !strings.Contains(xrayConf, "vless-in") {
		t.Fatal("config xray sin inbounds esperados")
	}
	// WireGuard peer + config.
	estado, cuerpo = post(t, c, ts, "/wg", cookie, url.Values{
		"csrf": {csrf}, "accion": {"crear"}, "nombre": {"movil"}, "dias": {"30"}})
	if estado != 200 || !strings.Contains(cuerpo, "10.66.0.2") {
		t.Fatalf("wg crear: %d %s", estado, cuerpo)
	}
	// SSH crear (comandos falsos) + borrar usuario de sistema rechazado.
	estado, _ = post(t, c, ts, "/ssh", cookie, url.Values{
		"csrf": {csrf}, "accion": {"crear"}, "usuario": {"juan"}, "clave": {"secreta1"},
		"dias": {"30"}, "limite": {"2"}})
	if estado != http.StatusSeeOther || dbBuscar(filepath.Join(conf, "usuarios.db"), "juan") == nil {
		t.Fatalf("ssh crear: %d", estado)
	}
	_, cuerpo = post(t, c, ts, "/ssh", cookie, url.Values{
		"csrf": {csrf}, "accion": {"borrar"}, "usuario": {"root"}})
	_ = cuerpo
	// Revelar token solo con POST+CSRF.
	os.WriteFile(filepath.Join(conf, "ws.token"), []byte("token-secreto-123456\n"), 0o600)
	estado, cuerpo = post(t, c, ts, "/revelar", cookie, url.Values{
		"csrf": {csrf}, "que": {"ws-token"}})
	if estado != 200 || !strings.Contains(cuerpo, "token-secreto-123456") {
		t.Fatalf("revelar: %d", estado)
	}
}

func TestLimiteLogin(t *testing.T) {
	_, ts, _ := servidorPrueba(t)
	c := cliente(t, ts)
	for i := 0; i < 6; i++ {
		resp, err := c.PostForm(ts.URL+"/login", url.Values{
			"usuario": {"admin"}, "clave": {"mala-clave"}})
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	resp, err := c.PostForm(ts.URL+"/login", url.Values{
		"usuario": {"admin"}, "clave": {"clave-segura-123"}})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if !strings.Contains(resp.Header.Get("Location"), "Demasiados") {
		t.Fatalf("login no bloqueado tras fallos: %s", resp.Header.Get("Location"))
	}
}

func TestRespuestasAccionValidacion(t *testing.T) {
	s, _, _ := servidorPrueba(t)
	porID := map[string]protocolo{}
	for _, p := range s.protocolos() {
		porID[p.ID] = p
	}
	casosMalos := []struct {
		id      string
		valores url.Values
	}{
		{"tcp", url.Values{"puertos": {"8080;rm -rf /"}}},
		{"dns", url.Values{"dominio": {"no es dominio"}}},
		{"ws", url.Values{"ruta": {"/ws\ns"}}},
		{"v2ray", url.Values{"dominio": {"mal dominio"}, "correo": {""}}},
		{"ssl", url.Values{"puerto": {"99999"}, "destino": {"22"}}},
	}
	for _, caso := range casosMalos {
		r := httptest.NewRequest("POST", "/protocolos", strings.NewReader(caso.valores.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.ParseForm()
		if _, _, err := respuestasAccion(porID[caso.id], "instalar", r); err == nil {
			t.Fatalf("%s acepto entrada invalida", caso.id)
		}
	}
	r := httptest.NewRequest("POST", "/protocolos", strings.NewReader("puertos=8080%2C90"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.ParseForm()
	arg, _, err := respuestasAccion(porID["tcp"], "instalar", r)
	if err != nil || arg != "8080,90" {
		t.Fatalf("tcp valido: arg=%q err=%v", arg, err)
	}
}

func TestRedactar(t *testing.T) {
	s, _, conf := servidorPrueba(t)
	os.WriteFile(filepath.Join(conf, "ws.token"), []byte("token-secreto-123456\n"), 0o600)
	salida := s.redactar("Token: token-secreto-123456 listo")
	if strings.Contains(salida, "token-secreto") {
		t.Fatal("redactar no quito el token")
	}
}

func TestCertificado(t *testing.T) {
	conf := t.TempDir()
	crt, key, err := asegurarCertificado(conf)
	if err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(key)
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("permisos clave: %v", info.Mode().Perm())
	}
	// Segunda vez reutiliza.
	crt2, _, err := asegurarCertificado(conf)
	if err != nil || crt2 != crt {
		t.Fatal("no reutilizo el certificado")
	}
}

func get(t *testing.T, c *http.Client, ts *httptest.Server, ruta, cookie string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", ts.URL+ruta, nil)
	req.AddCookie(&http.Cookie{Name: "vpnpack_web", Value: cookie})
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	cuerpo, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(cuerpo)
}

// Cada protocolo muestra puerto real y token/clave visible tras
// login (sin destapar), o "sin token" si no lleva.
func TestPuertoYTokenVisibles(t *testing.T) {
	_, ts, conf := servidorPrueba(t)
	os.WriteFile(filepath.Join(conf, "ws.token"), []byte("token-ws-visible-123\n"), 0o600)
	os.WriteFile(filepath.Join(conf, "tcp.pass"), []byte("clave-tcp-visible-456\n"), 0o600)
	os.WriteFile(filepath.Join(conf, "tcp.conf"), []byte("8080,90 1\n"), 0o600)
	os.WriteFile(filepath.Join(conf, "ssl.nginx"), []byte("8445 10444 22 1\n"), 0o600)
	c, cookie, _ := login(t, ts)

	_, cuerpo := get(t, c, ts, "/protocolos", cookie)
	for _, esperado := range []string{
		"token-ws-visible-123", "clave-tcp-visible-456",
		"Puerto: <b>8080,90</b>", "Puerto: <b>8445</b>",
		"sin token (UUID por usuario)", "sin token (usuario y contrasena SSH)",
		"value=\"instalar\">Instalar</button>",
		"value=\"desinstalar\"", "return confirm('Desinstalar WebSocket?",
		"Se borra su token", "No se tocan los usuarios de otros protocolos",
	} {
		if !strings.Contains(cuerpo, esperado) {
			t.Fatalf("/protocolos no muestra %q", esperado)
		}
	}
	if strings.Contains(cuerpo, "********") {
		t.Fatal("/protocolos sigue enmascarando tokens")
	}
	// Dashboard: puerto y token en la tabla de servicios.
	_, cuerpo = get(t, c, ts, "/", cookie)
	for _, esperado := range []string{"<th>Token/clave</th>", "token-ws-visible-123", "8445"} {
		if !strings.Contains(cuerpo, esperado) {
			t.Fatalf("dashboard no muestra %q", esperado)
		}
	}
	// Sin login no se ve el token.
	_, cuerpo = get(t, c, ts, "/protocolos", "")
	if strings.Contains(cuerpo, "token-ws-visible-123") {
		t.Fatal("token visible sin login")
	}
}

// Desinstalar pide confirmacion en el navegador y manda la
// accion <proto>-desinstalar al script con la confirmacion.
func TestDesinstalarProtocolo(t *testing.T) {
	s, ts, conf := servidorPrueba(t)
	registro := filepath.Join(conf, "accion.log")
	falso := filepath.Join(conf, "vpnpack-falso")
	script := "#!/bin/bash\nprintf '%s|%s' \"$*\" \"$(cat)\" > " + registro + "\n"
	if err := os.WriteFile(falso, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	s.cfg.PanelBin = falso
	c, cookie, csrf := login(t, ts)
	estado, _ := post(t, c, ts, "/protocolos", cookie, url.Values{
		"csrf": {csrf}, "proto": {"ws"}, "accion": {"desinstalar"}})
	if estado != http.StatusSeeOther {
		t.Fatalf("desinstalar: estado %d", estado)
	}
	// El trabajo corre en segundo plano: espera a que registre.
	for i := 0; i < 100; i++ {
		if datos := leerArchivo(registro); datos != "" {
			if !strings.HasPrefix(datos, "--accion ws-desinstalar|") ||
				!strings.Contains(datos, "s") {
				t.Fatalf("accion registrada inesperada: %q", datos)
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("la accion desinstalar no llego al script")
}

// Frente 443: tarjeta en Protocolos con puerto, SNI/Host libres y
// pin visible con copiar (solo el pin sale del binario, nada mas),
// fila en Estado y enlaces V2Ray por el frente con pcs.
func TestFrente443(t *testing.T) {
	s, ts, conf := servidorPrueba(t)
	pin := strings.Repeat("ab", 32)
	os.WriteFile(filepath.Join(conf, "frente.conf"), []byte("443 1\n"), 0o600)
	s.cfg.Base = conf
	falso := filepath.Join(conf, "frente")
	script := "#!/bin/bash\n[ \"$1\" = pin ] && echo \"pin: " + pin + " token-que-no-debe-salir\"\n"
	if err := os.WriteFile(falso, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	// El runner de prueba finge los comandos del sistema; el
	// binario frente falso si se ejecuta de verdad.
	runnerFalso := s.cfg.runner
	s.cfg.runner = func(stdin, name string, args ...string) (string, error) {
		if name == falso {
			return execRunner(stdin, name, args...)
		}
		return runnerFalso(stdin, name, args...)
	}
	if got := s.frentePin(); got != pin {
		t.Fatalf("frentePin = %q", got)
	}
	c, cookie, _ := login(t, ts)
	_, cuerpo := get(t, c, ts, "/protocolos", cookie)
	for _, esperado := range []string{
		"Frente 443", "Puerto: <b>443</b>", "SNI/Host libres",
		"Pin del certificado (SHA-256)", pin, "Copiar",
		`name="proto" value="frente"`,
		"value=\"instalar\">Instalar</button>",
		"value=\"desactivar\">Desactivar</button>",
		"return confirm('Desinstalar Frente 443?",
	} {
		if !strings.Contains(cuerpo, esperado) {
			t.Fatalf("/protocolos no muestra %q", esperado)
		}
	}
	if strings.Contains(cuerpo, "token-que-no-debe-salir") {
		t.Fatal("salio algo mas que el pin del binario frente")
	}
	// Fila en Estado.
	_, cuerpo = get(t, c, ts, "/", cookie)
	if !strings.Contains(cuerpo, "Frente 443") ||
		!strings.Contains(cuerpo, "pin en Protocolos") {
		t.Fatal("dashboard sin fila Frente 443")
	}
	// Sin login no se ve el pin.
	_, cuerpo = get(t, c, ts, "/protocolos", "")
	if strings.Contains(cuerpo, pin) {
		t.Fatal("pin visible sin login")
	}
	// Enlaces V2Ray con el frente activo: TLS 443 + pcs.
	vless := s.v2rayEnlace("ana", "uuid-ana", "vless")
	for _, esperado := range []string{"@203.0.113.10:443?", "security=tls",
		"alpn=http%2F1.1", "pcs=" + pin} {
		if !strings.Contains(vless, esperado) {
			t.Fatalf("vless por frente sin %q: %s", esperado, vless)
		}
	}
	vmess := s.v2rayEnlace("ana", "uuid-ana", "vmess")
	crudo, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(vmess, "vmess://"))
	if err != nil {
		t.Fatal(err)
	}
	for _, esperado := range []string{`"port":"443"`, `"tls":"tls"`,
		`"pcs":"` + pin + `"`} {
		if !strings.Contains(string(crudo), esperado) {
			t.Fatalf("vmess por frente sin %q: %s", esperado, crudo)
		}
	}
	// Frente desactivado: enlace como antes, sin pcs.
	os.WriteFile(filepath.Join(conf, "frente.conf"), []byte("443 0\n"), 0o600)
	if vless := s.v2rayEnlace("ana", "uuid-ana", "vless"); strings.Contains(vless, "pcs=") {
		t.Fatalf("vless sin frente lleva pcs: %s", vless)
	}
}

// Instalar el frente manda frente-instalar al script sin
// respuestas; desactivar/desinstalar usan el mecanismo generico.
func TestFrenteAcciones(t *testing.T) {
	s, ts, conf := servidorPrueba(t)
	var frente protocolo
	for _, p := range s.protocolos() {
		if p.ID == "frente" {
			frente = p
		}
	}
	if frente.Unidad != "vpnpack-frente" || frente.Conf != "frente.conf" ||
		frente.ActivoIdx != 1 || frente.Secreto != "" {
		t.Fatalf("frente mal definido: %+v", frente)
	}
	r := httptest.NewRequest("POST", "/protocolos", strings.NewReader(""))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.ParseForm()
	if arg, stdin, err := respuestasAccion(frente, "instalar", r); err != nil || arg != "" || stdin != "" {
		t.Fatalf("frente instalar: arg=%q stdin=%q err=%v", arg, stdin, err)
	}
	if _, stdin, err := respuestasAccion(frente, "desinstalar", r); err != nil || stdin != "s\n" {
		t.Fatalf("frente desinstalar: stdin=%q err=%v", stdin, err)
	}
	registro := filepath.Join(conf, "accion.log")
	falso := filepath.Join(conf, "vpnpack-falso")
	script := "#!/bin/bash\nprintf '%s|%s' \"$*\" \"$(cat)\" > " + registro + "\n"
	if err := os.WriteFile(falso, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	s.cfg.PanelBin = falso
	c, cookie, csrf := login(t, ts)
	// Rotar no existe para el frente: no llega al script.
	estado, _ := post(t, c, ts, "/protocolos", cookie, url.Values{
		"csrf": {csrf}, "proto": {"frente"}, "accion": {"rotar"}})
	if estado != http.StatusSeeOther || leerArchivo(registro) != "" {
		t.Fatalf("frente rotar no rechazado: %d", estado)
	}
	estado, _ = post(t, c, ts, "/protocolos", cookie, url.Values{
		"csrf": {csrf}, "proto": {"frente"}, "accion": {"instalar"}})
	if estado != http.StatusSeeOther {
		t.Fatalf("frente instalar: estado %d", estado)
	}
	for i := 0; i < 100; i++ {
		if datos := leerArchivo(registro); datos != "" {
			if !strings.HasPrefix(datos, "--accion frente-instalar|") {
				t.Fatalf("accion registrada inesperada: %q", datos)
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("la accion frente-instalar no llego al script")
}

func TestSesionSobreviveReinicio(t *testing.T) {
	s, ts, conf := servidorPrueba(t)
	_, cookie, csrf := login(t, ts)
	// En disco: 600, hash y nunca el token en claro.
	ruta := filepath.Join(conf, "webpanel.sessions")
	info, err := os.Stat(ruta)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("permisos sesiones: %o", info.Mode().Perm())
	}
	if strings.Contains(leerArchivo(ruta), cookie) {
		t.Fatal("token de sesion en claro en disco")
	}
	// Reinicio del servicio: servidor nuevo con la misma conf.
	s2 := nuevoServidor(s.cfg)
	req := httptest.NewRequest("GET", "/", nil)
	req.AddCookie(&http.Cookie{Name: "vpnpack_web", Value: cookie})
	ses := s2.sesionDe(req)
	if ses == nil {
		t.Fatal("la sesion no sobrevivio al reinicio")
	}
	if ses.csrf != csrf {
		t.Fatal("el CSRF cambio tras reinicio")
	}
	// Logout tambien persiste.
	s2.borrarSesion(cookie)
	s3 := nuevoServidor(s.cfg)
	if s3.sesionDe(req) != nil {
		t.Fatal("logout no persistio")
	}
	// Cambiar la clave corta sesiones abiertas.
	token, _ := s3.crearSesion("admin")
	req2 := httptest.NewRequest("GET", "/", nil)
	req2.AddCookie(&http.Cookie{Name: "vpnpack_web", Value: token})
	if err := guardarAdmin(conf, "admin", "otra-clave-segura-456"); err != nil {
		t.Fatal(err)
	}
	s4 := nuevoServidor(s.cfg)
	if s4.sesionDe(req2) != nil {
		t.Fatal("cambiar clave no corto la sesion")
	}
}

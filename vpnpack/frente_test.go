// Pruebas locales del frente unico TLS: backends falsos en
// 127.0.0.1 y clientes TLS reales con SNI/Host libres.
package main

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---------- Utilidades ----------

type bufferSeguroFrente struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *bufferSeguroFrente) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *bufferSeguroFrente) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

func escribirConfFrente(t *testing.T, confDir, archivo, contenido string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(confDir, archivo), []byte(contenido), 0o600); err != nil {
		t.Fatal(err)
	}
}

// arrancarFrente levanta el frente en un puerto libre con
// timeouts cortos y devuelve su direccion y el registro.
func arrancarFrente(t *testing.T, confDir, h2Backend string) (string, *bufferSeguroFrente) {
	t.Helper()
	registro := &bufferSeguroFrente{}
	servidor := nuevoServidorFrente(confDir, h2Backend)
	servidor.certs.leDir = filepath.Join(confDir, "sin-letsencrypt")
	servidor.registro = registro
	servidor.eventos.salida = registro
	servidor.timeoutHandshake = 5 * time.Second
	servidor.timeoutCabeceras = 5 * time.Second
	servidor.esperaSSH = 150 * time.Millisecond
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go servidor.servir(ln)
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String(), registro
}

func marcarTLSFrente(t *testing.T, direccion, sni string, alpn ...string) *tls.Conn {
	t.Helper()
	conn, err := tls.Dial("tcp", direccion, &tls.Config{
		InsecureSkipVerify: true, // certificado autofirmado de prueba
		ServerName:         sni,
		NextProtos:         alpn,
	})
	if err != nil {
		t.Fatalf("TLS a %s: %v", direccion, err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	t.Cleanup(func() { conn.Close() })
	return conn
}

// backendHTTPFalso lee cabeceras, las entrega por el canal y
// deja la conexion al manejador.
func backendHTTPFalso(t *testing.T, manejador func(conn net.Conn, lector *bufio.Reader, cabeceras string)) (int, chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	peticiones := make(chan string, 16)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
				lector := bufio.NewReader(conn)
				var b strings.Builder
				for {
					linea, err := lector.ReadString('\n')
					b.WriteString(linea)
					if err != nil || linea == "\r\n" || linea == "\n" {
						break
					}
				}
				peticiones <- b.String()
				manejador(conn, lector, b.String())
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, peticiones
}

// backendEcoHTTP responde 200 con un identificador y cierra.
func backendEcoHTTP(t *testing.T, identificador string) (int, chan string) {
	return backendHTTPFalso(t, func(conn net.Conn, lector *bufio.Reader, cabeceras string) {
		fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
			len(identificador), identificador)
	})
}

func pedirHTTPFrente(t *testing.T, direccion, peticion string) string {
	t.Helper()
	conn := marcarTLSFrente(t, direccion, "sni.libre.example", "http/1.1")
	if _, err := io.WriteString(conn, peticion); err != nil {
		t.Fatal(err)
	}
	respuesta, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}
	return string(respuesta)
}

func siguientePeticionFrente(t *testing.T, peticiones chan string) string {
	t.Helper()
	select {
	case p := <-peticiones:
		return p
	case <-time.After(5 * time.Second):
		t.Fatal("el backend no recibio la peticion")
		return ""
	}
}

// ---------- SSH sobre TLS ----------

func TestFrenteSSHSNILibre(t *testing.T) {
	// SSH falso: lee el banner del cliente y responde el suyo.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	banners := make(chan string, 4)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
				lector := bufio.NewReader(conn)
				// Como un sshd de verdad: banner primero.
				io.WriteString(conn, "SSH-2.0-servidor-falso\r\n")
				banner, _ := lector.ReadString('\n')
				banners <- banner
				// Eco de lo demas que mande el cliente.
				io.Copy(conn, lector)
			}()
		}
	}()
	puertoSSH := ln.Addr().(*net.TCPAddr).Port

	confDir := t.TempDir()
	escribirConfFrente(t, confDir, "ssl.nginx",
		fmt.Sprintf("443 10444 %d 1\n", puertoSSH))
	direccion, _ := arrancarFrente(t, confDir, "127.0.0.1:10443")

	// Cliente que manda su banner al momento, SNI arbitrario.
	conn := marcarTLSFrente(t, direccion, "cualquier.sni.example", "http/1.1")
	if got := conn.ConnectionState().NegotiatedProtocol; got != "http/1.1" {
		t.Fatalf("ALPN negociado = %q, queria http/1.1", got)
	}
	io.WriteString(conn, "SSH-2.0-cliente\r\n")
	lector := bufio.NewReader(conn)
	banner, err := lector.ReadString('\n')
	if err != nil || banner != "SSH-2.0-servidor-falso\r\n" {
		t.Fatalf("banner del servidor = %q, err=%v", banner, err)
	}
	select {
	case recibido := <-banners:
		if recibido != "SSH-2.0-cliente\r\n" {
			t.Fatalf("el backend recibio %q", recibido)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("el backend SSH no recibio el banner")
	}
	// El relevo sigue vivo tras el banner.
	io.WriteString(conn, "datos-ssh")
	eco := make([]byte, len("datos-ssh"))
	if _, err := io.ReadFull(lector, eco); err != nil || string(eco) != "datos-ssh" {
		t.Fatalf("eco SSH = %q, err=%v", eco, err)
	}
	conn.Close()

	// Cliente que espera el banner del servidor antes de
	// mandar el suyo (como JSch): tambien debe entrar a SSH.
	conn2 := marcarTLSFrente(t, direccion, "otro.sni.example")
	lector2 := bufio.NewReader(conn2)
	banner2, err := lector2.ReadString('\n')
	if err != nil || banner2 != "SSH-2.0-servidor-falso\r\n" {
		t.Fatalf("banner sin mandar nada = %q, err=%v", banner2, err)
	}
}

func TestFrenteSSHInactivoNoReleva(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	contactado := make(chan struct{}, 1)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			contactado <- struct{}{}
			conn.Close()
		}
	}()

	confDir := t.TempDir()
	escribirConfFrente(t, confDir, "ssl.nginx",
		fmt.Sprintf("443 10444 %d 0\n", ln.Addr().(*net.TCPAddr).Port))
	direccion, _ := arrancarFrente(t, confDir, "127.0.0.1:10443")

	conn := marcarTLSFrente(t, direccion, "sni.example", "http/1.1")
	io.WriteString(conn, "SSH-2.0-cliente\r\n")
	datos, _ := io.ReadAll(conn)
	if len(datos) != 0 {
		t.Fatalf("con SSL inactivo llegaron datos: %q", datos)
	}
	select {
	case <-contactado:
		t.Fatal("se relevo a SSH estando inactivo")
	case <-time.After(300 * time.Millisecond):
	}
}

// ---------- Rutas HTTP/1.1 ----------

func TestFrenteWebSocketEcoYXRealIP(t *testing.T) {
	puertoWS, peticiones := backendHTTPFalso(t, func(conn net.Conn, lector *bufio.Reader, cabeceras string) {
		io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\n"+
			"Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		io.Copy(conn, lector) // eco crudo tras el 101
	})

	confDir := t.TempDir()
	escribirConfFrente(t, confDir, "ws.nginx",
		fmt.Sprintf("/ws-ssh %d 1 0\n", puertoWS))
	direccion, registro := arrancarFrente(t, confDir, "127.0.0.1:10443")

	// Como un navegador: ofrece h2 y http/1.1; debe entrar por
	// http/1.1 para poder rutear por ruta.
	conn := marcarTLSFrente(t, direccion, "bug.host.example", "h2", "http/1.1")
	if got := conn.ConnectionState().NegotiatedProtocol; got != "http/1.1" {
		t.Fatalf("ALPN negociado = %q, queria http/1.1", got)
	}
	io.WriteString(conn, "GET /ws-ssh HTTP/1.1\r\n"+
		"Host: host.libre.example\r\n"+
		"Connection: Upgrade\r\n"+
		"Upgrade: websocket\r\n"+
		"X-VPNPACK-Token: token-secreto-de-prueba\r\n"+
		"X-Real-IP: 1.2.3.4\r\n"+
		"X-Forwarded-For: 5.6.7.8\r\n"+
		"\r\n")
	lector := bufio.NewReader(conn)
	var respuesta strings.Builder
	for {
		linea, err := lector.ReadString('\n')
		respuesta.WriteString(linea)
		if err != nil || linea == "\r\n" {
			break
		}
	}
	if !strings.Contains(respuesta.String(), "101 Switching Protocols") {
		t.Fatalf("respuesta WS inesperada: %q", respuesta.String())
	}
	// Eco tras el upgrade, en ambos sentidos.
	io.WriteString(conn, "hola-ws")
	eco := make([]byte, len("hola-ws"))
	if _, err := io.ReadFull(lector, eco); err != nil || string(eco) != "hola-ws" {
		t.Fatalf("eco WS = %q, err=%v", eco, err)
	}
	conn.Close()

	recibida := siguientePeticionFrente(t, peticiones)
	for _, esperado := range []string{
		"GET /ws-ssh HTTP/1.1\r\n",
		"Host: host.libre.example\r\n",
		"Upgrade: websocket\r\n",
		"X-VPNPACK-Token: token-secreto-de-prueba\r\n",
		"X-Real-IP: 127.0.0.1\r\n",
		"X-Forwarded-For: 127.0.0.1\r\n",
	} {
		if !strings.Contains(recibida, esperado) {
			t.Fatalf("al backend le falta %q en:\n%s", esperado, recibida)
		}
	}
	for _, prohibido := range []string{"1.2.3.4", "5.6.7.8"} {
		if strings.Contains(recibida, prohibido) {
			t.Fatalf("la IP inyectada %s llego al backend:\n%s", prohibido, recibida)
		}
	}
	if n := strings.Count(recibida, "X-Real-IP:"); n != 1 {
		t.Fatalf("X-Real-IP aparece %d veces:\n%s", n, recibida)
	}
	// El registro no lleva SNI, Host, ruta ni token.
	registroTexto := registro.String()
	for _, secreto := range []string{
		"bug.host.example", "host.libre.example", "/ws-ssh",
		"token-secreto-de-prueba",
	} {
		if strings.Contains(registroTexto, secreto) {
			t.Fatalf("el registro filtra %q:\n%s", secreto, registroTexto)
		}
	}
}

func TestFrenteMeekPost(t *testing.T) {
	puertoMeek, peticiones := backendHTTPFalso(t, func(conn net.Conn, lector *bufio.Reader, cabeceras string) {
		longitud := 0
		for _, linea := range strings.Split(cabeceras, "\r\n") {
			if strings.HasPrefix(strings.ToLower(linea), "content-length:") {
				longitud, _ = strconv.Atoi(strings.TrimSpace(linea[len("content-length:"):]))
			}
		}
		cuerpo := make([]byte, longitud)
		io.ReadFull(lector, cuerpo)
		fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
			len(cuerpo), cuerpo)
	})

	confDir := t.TempDir()
	escribirConfFrente(t, confDir, "meektls.nginx",
		fmt.Sprintf("/meektls %d 1 0\n", puertoMeek))
	direccion, _ := arrancarFrente(t, confDir, "127.0.0.1:10443")

	respuesta := pedirHTTPFrente(t, direccion,
		"POST /meektls HTTP/1.1\r\n"+
			"Host: libre.example\r\n"+
			"Content-Type: application/octet-stream\r\n"+
			"Content-Length: 10\r\n"+
			"\r\n"+
			"datos-meek")
	if !strings.Contains(respuesta, "200 OK") ||
		!strings.HasSuffix(respuesta, "datos-meek") {
		t.Fatalf("respuesta MEEKTLS inesperada: %q", respuesta)
	}
	recibida := siguientePeticionFrente(t, peticiones)
	if !strings.HasPrefix(recibida, "POST /meektls HTTP/1.1\r\n") ||
		!strings.Contains(recibida, "X-Real-IP: 127.0.0.1\r\n") {
		t.Fatalf("peticion al backend inesperada:\n%s", recibida)
	}
}

func TestFrenteRutasXlessWgwsVlessVmess(t *testing.T) {
	puertoXless, _ := backendEcoHTTP(t, "xless-ok")
	puertoWgws, _ := backendEcoHTTP(t, "wgws-ok")
	puertoVless, _ := backendEcoHTTP(t, "vless-ok")
	puertoVmess, _ := backendEcoHTTP(t, "vmess-ok")

	confDir := t.TempDir()
	escribirConfFrente(t, confDir, "xless.nginx",
		fmt.Sprintf("/xless %d 1 0 8446\n", puertoXless))
	escribirConfFrente(t, confDir, "wgws.nginx",
		fmt.Sprintf("/wg %d 1 0 51820\n", puertoWgws))
	escribirConfFrente(t, confDir, "v2ray.nginx", "443 - 1\n")
	escribirConfFrente(t, confDir, "v2ray.puertos",
		fmt.Sprintf("%d %d\n", puertoVless, puertoVmess))
	direccion, _ := arrancarFrente(t, confDir, "127.0.0.1:10443")

	for ruta, esperado := range map[string]string{
		"/xless":         "xless-ok",
		"/wg":            "wgws-ok",
		"/vless":         "vless-ok",
		"/vmess":         "vmess-ok",
		"/vless?ed=2048": "vless-ok", // la query no rompe la ruta exacta
	} {
		respuesta := pedirHTTPFrente(t, direccion,
			"GET "+ruta+" HTTP/1.1\r\nHost: libre.example\r\n"+
				"Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		if !strings.HasSuffix(respuesta, esperado) {
			t.Fatalf("ruta %s: respuesta %q, queria terminar en %q",
				ruta, respuesta, esperado)
		}
	}
}

func TestFrente404RutaDesconocidaEInactiva(t *testing.T) {
	puertoWS, _ := backendEcoHTTP(t, "ws-ok")
	puertoXh2, _ := backendEcoHTTP(t, "xh2-no-debe")

	confDir := t.TempDir()
	escribirConfFrente(t, confDir, "ws.nginx",
		fmt.Sprintf("/ws-ssh %d 0 0\n", puertoWS)) // inactiva
	escribirConfFrente(t, confDir, "xh2.nginx",
		fmt.Sprintf("/xh2 %d 1 0\n", puertoXh2)) // activa, pero solo h2
	// V2Ray sin TLS: /vless no entra por aqui.
	escribirConfFrente(t, confDir, "v2ray.nginx", "80 - 0\n")
	direccion, _ := arrancarFrente(t, confDir, "127.0.0.1:10443")

	for _, ruta := range []string{"/no-existe", "/ws-ssh", "/xh2", "/vless", "/"} {
		respuesta := pedirHTTPFrente(t, direccion,
			"GET "+ruta+" HTTP/1.1\r\nHost: libre.example\r\n\r\n")
		if !strings.Contains(respuesta, "404 Not Found") {
			t.Fatalf("ruta %s: respuesta %q, queria 404", ruta, respuesta)
		}
	}

	// Cabeceras por encima de 64K: tambien 404 generico.
	respuesta := pedirHTTPFrente(t, direccion,
		"GET /ws-ssh HTTP/1.1\r\nHost: libre.example\r\n"+
			"X-Relleno: "+strings.Repeat("a", 70*1024)+"\r\n\r\n")
	if !strings.Contains(respuesta, "404 Not Found") {
		t.Fatalf("cabeceras enormes: respuesta %q, queria 404", respuesta)
	}
}

func TestFrenteConfDinamicaSinReiniciar(t *testing.T) {
	puertoWS, _ := backendEcoHTTP(t, "ws-ok")
	confDir := t.TempDir()
	escribirConfFrente(t, confDir, "ws.nginx",
		fmt.Sprintf("/ws-ssh %d 0 0\n", puertoWS))
	direccion, _ := arrancarFrente(t, confDir, "127.0.0.1:10443")

	peticion := "GET /ws-ssh HTTP/1.1\r\nHost: libre.example\r\n\r\n"
	if respuesta := pedirHTTPFrente(t, direccion, peticion); !strings.Contains(respuesta, "404") {
		t.Fatalf("inactiva: %q", respuesta)
	}
	escribirConfFrente(t, confDir, "ws.nginx",
		fmt.Sprintf("/ws-ssh %d 1 0\n", puertoWS))
	if respuesta := pedirHTTPFrente(t, direccion, peticion); !strings.HasSuffix(respuesta, "ws-ok") {
		t.Fatalf("tras activar sin reiniciar: %q", respuesta)
	}
}

// ---------- Solo-h2 en crudo ----------

func TestFrenteSoloH2CrudoAlBackend(t *testing.T) {
	// Backend TLS falso tipo Nginx interno: solo h2, SNI libre.
	certificado, _, _ := certificadoPruebaFrente(t, "interno.example")
	sniVisto := make(chan string, 1)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
				config := &tls.Config{
					Certificates: []tls.Certificate{certificado},
					NextProtos:   []string{"h2"},
					GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
						sniVisto <- hello.ServerName
						return nil, nil
					},
				}
				conexionTLS := tls.Server(conn, config)
				if err := conexionTLS.Handshake(); err != nil {
					return
				}
				io.Copy(conexionTLS, conexionTLS) // eco
			}()
		}
	}()

	confDir := t.TempDir()
	escribirConfFrente(t, confDir, "xh2.nginx", "/xh2 10005 1 0\n")
	direccion, _ := arrancarFrente(t, confDir, ln.Addr().String())

	conn := marcarTLSFrente(t, direccion, "sni.libre.example", "h2")
	if got := conn.ConnectionState().NegotiatedProtocol; got != "h2" {
		t.Fatalf("ALPN negociado = %q, queria h2", got)
	}
	io.WriteString(conn, "trama-h2")
	eco := make([]byte, len("trama-h2"))
	if _, err := io.ReadFull(conn, eco); err != nil || string(eco) != "trama-h2" {
		t.Fatalf("eco h2 = %q, err=%v", eco, err)
	}
	select {
	case sni := <-sniVisto:
		if sni != "sni.libre.example" {
			t.Fatalf("el backend vio SNI %q; el ClientHello debia llegar crudo", sni)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("el backend h2 no vio el ClientHello")
	}
}

// ---------- Certificado y pin ----------

// certificadoPruebaFrente genera un autofirmado y devuelve el
// tls.Certificate y su PEM de certificado y clave por separado.
func certificadoPruebaFrente(t *testing.T, nombre string) (tls.Certificate, []byte, []byte) {
	t.Helper()
	clave, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	plantilla := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: nombre},
		DNSNames:     []string{nombre},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(1, 0, 0),
		IsCA:         true, BasicConstraintsValid: true,
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, plantilla, plantilla,
		&clave.PublicKey, clave)
	if err != nil {
		t.Fatal(err)
	}
	claveDER, err := x509.MarshalECPrivateKey(clave)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	clavePEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: claveDER})
	certificado, err := tls.X509KeyPair(certPEM, clavePEM)
	if err != nil {
		t.Fatal(err)
	}
	return certificado, certPEM, clavePEM
}

func TestFrentePinAutofirmadoPersistente(t *testing.T) {
	confDir := t.TempDir()
	var salida, errores bytes.Buffer
	if codigo := ejecutarFrente([]string{"pin", "--conf", confDir}, &salida, &errores); codigo != 0 {
		t.Fatalf("pin devolvio %d: %s", codigo, errores.String())
	}
	pin := strings.TrimSpace(salida.String())
	if len(pin) != 64 {
		t.Fatalf("pin = %q, queria 64 hex", pin)
	}
	if _, err := hex.DecodeString(pin); err != nil || pin != strings.ToLower(pin) {
		t.Fatalf("pin no es hex minuscula: %q", pin)
	}

	// Persistente con permisos 600 y mismo pin la segunda vez.
	info, err := os.Stat(filepath.Join(confDir, "frente.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("frente.pem permisos %o, queria 600", info.Mode().Perm())
	}
	salida.Reset()
	if codigo := ejecutarFrente([]string{"--conf", confDir, "pin"}, &salida, &errores); codigo != 0 {
		t.Fatalf("pin (banderas primero) devolvio %d: %s", codigo, errores.String())
	}
	if strings.TrimSpace(salida.String()) != pin {
		t.Fatal("el pin cambio entre llamadas: no es persistente")
	}

	// Y es el certificado que el frente presenta de verdad.
	direccion, _ := arrancarFrente(t, confDir, "127.0.0.1:10443")
	conn := marcarTLSFrente(t, direccion, "sni.libre.example", "http/1.1")
	presentado := conn.ConnectionState().PeerCertificates[0].Raw
	suma := sha256.Sum256(presentado)
	if hex.EncodeToString(suma[:]) != pin {
		t.Fatal("el pin no coincide con el certificado presentado")
	}
}

func TestFrenteCertificadoLetsEncryptYRecarga(t *testing.T) {
	confDir := t.TempDir()
	leDir := filepath.Join(confDir, "letsencrypt")
	dominioDir := filepath.Join(leDir, "dominio.example")
	if err := os.MkdirAll(dominioDir, 0o755); err != nil {
		t.Fatal(err)
	}
	escribirConfFrente(t, confDir, "v2ray.nginx", "443 dominio.example 1\n")

	ponerCertificado := func() string {
		certificado, certPEM, clavePEM := certificadoPruebaFrente(t, "dominio.example")
		if err := os.WriteFile(filepath.Join(dominioDir, "fullchain.pem"), certPEM, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dominioDir, "privkey.pem"), clavePEM, 0o600); err != nil {
			t.Fatal(err)
		}
		suma := sha256.Sum256(certificado.Certificate[0])
		return hex.EncodeToString(suma[:])
	}

	proveedor := &proveedorCertFrente{confDir: confDir, leDir: leDir}
	pinEsperado := ponerCertificado()
	pin, err := pinCertificadoFrente(confDir, leDir)
	if err != nil || pin != pinEsperado {
		t.Fatalf("pin con Let's Encrypt = %q, err=%v; queria %q", pin, err, pinEsperado)
	}
	primero, err := proveedor.obtener()
	if err != nil {
		t.Fatal(err)
	}
	suma := sha256.Sum256(primero.Certificate[0])
	if hex.EncodeToString(suma[:]) != pinEsperado {
		t.Fatal("el proveedor no presento el certificado de Let's Encrypt")
	}

	// Renovacion: otro certificado con fecha posterior se
	// recarga sin reiniciar.
	pinNuevo := ponerCertificado()
	futuro := time.Now().Add(2 * time.Hour)
	for _, archivo := range []string{"fullchain.pem", "privkey.pem"} {
		if err := os.Chtimes(filepath.Join(dominioDir, archivo), futuro, futuro); err != nil {
			t.Fatal(err)
		}
	}
	segundo, err := proveedor.obtener()
	if err != nil {
		t.Fatal(err)
	}
	suma = sha256.Sum256(segundo.Certificate[0])
	if hex.EncodeToString(suma[:]) != pinNuevo {
		t.Fatal("no se recargo el certificado renovado")
	}
}

// ---------- Limites y ALPN ----------

func TestFrenteLimites(t *testing.T) {
	limites := &limitesFrente{porIP: map[string]int{}, maxGlobal: 3, maxIP: 2}
	if !limites.adquirir("10.0.0.1") || !limites.adquirir("10.0.0.1") {
		t.Fatal("las dos primeras de una IP deben entrar")
	}
	if limites.adquirir("10.0.0.1") {
		t.Fatal("la tercera de la misma IP debe chocar con el limite por IP")
	}
	if !limites.adquirir("10.0.0.2") {
		t.Fatal("otra IP debe entrar")
	}
	if limites.adquirir("10.0.0.3") {
		t.Fatal("el limite global debe cortar")
	}
	limites.liberar("10.0.0.1")
	if !limites.adquirir("10.0.0.3") {
		t.Fatal("tras liberar debe caber otra")
	}
}

func TestFrenteParseoALPN(t *testing.T) {
	// ClientHello real capturado de un cliente TLS de Go.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	type resultado struct {
		leido []byte
		alpn  []string
		err   error
	}
	resultados := make(chan resultado, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			resultados <- resultado{err: err}
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		leido, alpn, err := vistazoClientHelloFrente(conn)
		resultados <- resultado{leido, alpn, err}
	}()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	cliente := tls.Client(conn, &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         "sni.example",
		NextProtos:         []string{"h2", "http/1.1"},
	})
	// El handshake no puede terminar (nadie responde), pero el
	// ClientHello sale al primer intento.
	go cliente.Handshake()
	res := <-resultados
	if res.err != nil {
		t.Fatal(res.err)
	}
	if len(res.alpn) != 2 || res.alpn[0] != "h2" || res.alpn[1] != "http/1.1" {
		t.Fatalf("ALPN parseado = %v", res.alpn)
	}
	if len(res.leido) == 0 || res.leido[0] != 22 {
		t.Fatal("los bytes leidos no parecen el record del ClientHello")
	}
}

func TestFrenteHalfClose(t *testing.T) {
	// El backend lee hasta EOF y solo entonces responde: si el
	// frente cerrara del todo al ver el EOF del cliente, la
	// respuesta se perderia.
	puerto, _ := backendHTTPFalso(t, func(conn net.Conn, lector *bufio.Reader, cabeceras string) {
		cuerpo, _ := io.ReadAll(lector)
		fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
			len(cuerpo), cuerpo)
	})
	confDir := t.TempDir()
	escribirConfFrente(t, confDir, "meektls.nginx",
		fmt.Sprintf("/meektls %d 1 0\n", puerto))
	direccion, _ := arrancarFrente(t, confDir, "127.0.0.1:10443")

	conn := marcarTLSFrente(t, direccion, "sni.example", "http/1.1")
	io.WriteString(conn, "POST /meektls HTTP/1.1\r\nHost: libre.example\r\n"+
		"Transfer-Encoding: chunked\r\n\r\n4\r\nhola\r\n0\r\n\r\n")
	if err := conn.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	respuesta, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(string(respuesta), "4\r\nhola\r\n0\r\n\r\n") {
		t.Fatalf("respuesta tras half-close: %q", respuesta)
	}
}

func TestFrenteConfPorDefecto(t *testing.T) {
	confDir := t.TempDir()
	// Sin v2ray.puertos: 10001/10002. SSL activo sin destino
	// valido: 22.
	escribirConfFrente(t, confDir, "v2ray.nginx", "443 dominio.example 1\n")
	escribirConfFrente(t, confDir, "ssl.nginx", "443 10444 - 1\n")
	conf := leerConfFrente(confDir)
	if conf.rutas["/vless"] != 10001 || conf.rutas["/vmess"] != 10002 {
		t.Fatalf("puertos V2Ray por defecto: %v", conf.rutas)
	}
	if !conf.sshActivo || conf.sshDestino != 22 {
		t.Fatalf("SSH por defecto: activo=%v destino=%d", conf.sshActivo, conf.sshDestino)
	}
}

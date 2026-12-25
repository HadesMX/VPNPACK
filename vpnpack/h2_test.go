// Pruebas del contrato XH2 con un cliente HTTP/2 real contra
// el servidor TLS local (sin Nginx de por medio): sin token
// 404, con token PING/PONG, OPEN/DATA con eco y OPEN a destino
// privado rechazado. Las tramas se arman y se leen a mano para
// verificar el formato del contrato, no con el codigo del
// servidor.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

const tokenPrueba = "token-de-prueba-xh2"

// arrancar levanta el servidor XH2 en 127.0.0.1 puerto libre y
// devuelve la URL base y un cliente HTTP/2 (TLS sin verificar,
// como Nginx con grpc_ssl_verify off).
func arrancar(t *testing.T, allowPrivate int) (string, *http.Client) {
	t.Helper()
	tokenFile := filepath.Join(t.TempDir(), "h2.token")
	if err := os.WriteFile(tokenFile, []byte(tokenPrueba+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := configDefecto()
	cfg.tokenFile = tokenFile
	cfg.allowPrivate = allowPrivate
	srv := nuevoServidor(cfg)
	httpSrv, err := srv.servidorHTTP()
	if err != nil {
		t.Fatal(err)
	}
	escucha, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go httpSrv.ServeTLS(escucha, "", "")
	t.Cleanup(func() {
		srv.cerrar()
		httpSrv.Close()
	})
	cliente := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			ForceAttemptHTTP2: true,
		},
	}
	return "https://" + escucha.Addr().String(), cliente
}

// trama arma una trama del contrato a mano.
func trama(tipo byte, streamID uint32, payload []byte) []byte {
	b := make([]byte, 7+len(payload))
	b[0] = tipo
	binary.BigEndian.PutUint32(b[1:5], streamID)
	binary.BigEndian.PutUint16(b[5:7], uint16(len(payload)))
	copy(b[7:], payload)
	return b
}

// abrirStream abre el POST HTTP/2 con token y devuelve el
// escritor de subida y el lector de bajada.
func abrirStream(t *testing.T, base string, cliente *http.Client) (*io.PipeWriter, *bufio.Reader, context.CancelFunc) {
	t.Helper()
	ctx, cancelar := context.WithTimeout(context.Background(), 15*time.Second)
	subida, escritor := io.Pipe()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		base+"/xh2", subida)
	if err != nil {
		cancelar()
		t.Fatal(err)
	}
	req.Header.Set("X-VPNPACK-Token", tokenPrueba)
	req.Header.Set("Content-Type", "video/mp2t")
	req.Header.Set("Accept", "video/mp2t")
	req.Header.Set("User-Agent", "prueba-xh2")
	resp, err := cliente.Do(req)
	if err != nil {
		cancelar()
		t.Fatalf("POST /xh2: %v", err)
	}
	if resp.ProtoMajor != 2 {
		cancelar()
		t.Fatalf("protocolo = %s, se esperaba HTTP/2", resp.Proto)
	}
	if resp.StatusCode != http.StatusOK {
		cancelar()
		t.Fatalf("estado = %d, se esperaba 200", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "video/mp2t" {
		cancelar()
		t.Fatalf("Content-Type = %q, se esperaba video/mp2t", ct)
	}
	t.Cleanup(func() {
		escritor.Close()
		resp.Body.Close()
		cancelar()
	})
	return escritor, bufio.NewReader(resp.Body), cancelar
}

// leerTrama lee una trama de bajada con plazo, saltando el
// PAD inicial que el servidor manda tras el 200.
func leerTrama(t *testing.T, lector *bufio.Reader) (byte, uint32, []byte) {
	t.Helper()
	for {
		tipo, streamID, payload := leerTramaCruda(t, lector)
		if tipo != tramaPAD {
			return tipo, streamID, payload
		}
	}
}

func leerTramaCruda(t *testing.T, lector *bufio.Reader) (byte, uint32, []byte) {
	t.Helper()
	type resultado struct {
		tipo     byte
		streamID uint32
		payload  []byte
		err      error
	}
	canal := make(chan resultado, 1)
	go func() {
		cabecera := make([]byte, 7)
		if _, err := io.ReadFull(lector, cabecera); err != nil {
			canal <- resultado{err: err}
			return
		}
		longitud := int(binary.BigEndian.Uint16(cabecera[5:7]))
		payload := make([]byte, longitud)
		if _, err := io.ReadFull(lector, payload); err != nil {
			canal <- resultado{err: err}
			return
		}
		canal <- resultado{
			tipo:     cabecera[0],
			streamID: binary.BigEndian.Uint32(cabecera[1:5]),
			payload:  payload,
		}
	}()
	select {
	case r := <-canal:
		if r.err != nil {
			t.Fatalf("leyendo trama: %v", r.err)
		}
		return r.tipo, r.streamID, r.payload
	case <-time.After(5 * time.Second):
		t.Fatal("plazo agotado esperando trama de bajada")
		return 0, 0, nil
	}
}

func enviar(t *testing.T, escritor *io.PipeWriter, datos []byte) {
	t.Helper()
	if _, err := escritor.Write(datos); err != nil {
		t.Fatalf("enviando trama: %v", err)
	}
}

// destinoIPv4 arma el payload de OPEN a una IPv4:puerto.
func destinoIPv4(ip string, puerto int) []byte {
	payload := []byte{1}
	payload = append(payload, net.ParseIP(ip).To4()...)
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], uint16(puerto))
	return append(payload, p[:]...)
}

// servidorEco levanta un TCP que devuelve lo que recibe.
func servidorEco(t *testing.T) int {
	t.Helper()
	escucha, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { escucha.Close() })
	go func() {
		for {
			conn, err := escucha.Accept()
			if err != nil {
				return
			}
			go io.Copy(conn, conn)
		}
	}()
	return escucha.Addr().(*net.TCPAddr).Port
}

func TestSinToken404(t *testing.T) {
	base, cliente := arrancar(t, 0)
	for _, caso := range []struct {
		nombre string
		ruta   string
		token  string
	}{
		{"sin token", "/xh2", ""},
		{"token malo", "/xh2", "otro-token"},
		{"ruta mala", "/otra-ruta", tokenPrueba},
	} {
		req, err := http.NewRequest(http.MethodPost, base+caso.ruta,
			bytes.NewReader(nil))
		if err != nil {
			t.Fatal(err)
		}
		if caso.token != "" {
			req.Header.Set("X-VPNPACK-Token", caso.token)
		}
		resp, err := cliente.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", caso.nombre, err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.ProtoMajor != 2 {
			t.Fatalf("%s: protocolo = %s, se esperaba HTTP/2",
				caso.nombre, resp.Proto)
		}
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("%s: estado = %d, se esperaba 404",
				caso.nombre, resp.StatusCode)
		}
	}
}

func TestPingPong(t *testing.T) {
	base, cliente := arrancar(t, 0)
	escritor, lector, _ := abrirStream(t, base, cliente)
	enviar(t, escritor, trama(6, 0, []byte("hola")))
	tipo, streamID, payload := leerTrama(t, lector)
	if tipo != 7 || streamID != 0 || string(payload) != "hola" {
		t.Fatalf("PONG = tipo %d stream %d payload %q", tipo, streamID, payload)
	}
}

func TestOpenDataEco(t *testing.T) {
	puertoEco := servidorEco(t)
	// allow-private 1: el eco vive en 127.0.0.1 (solo pruebas).
	base, cliente := arrancar(t, 1)
	escritor, lector, _ := abrirStream(t, base, cliente)

	enviar(t, escritor, trama(1, 7, destinoIPv4("127.0.0.1", puertoEco)))
	tipo, streamID, _ := leerTrama(t, lector)
	if tipo != 4 || streamID != 7 {
		t.Fatalf("OPEN_OK = tipo %d stream %d, se esperaba 4/7", tipo, streamID)
	}

	enviar(t, escritor, trama(2, 7, []byte("eco xh2")))
	tipo, streamID, payload := leerTrama(t, lector)
	if tipo != 2 || streamID != 7 || string(payload) != "eco xh2" {
		t.Fatalf("DATA eco = tipo %d stream %d payload %q",
			tipo, streamID, payload)
	}

	enviar(t, escritor, trama(3, 7, nil))
}

func TestOpenPrivadoRechazado(t *testing.T) {
	puertoEco := servidorEco(t)
	// Sin allow-private: aunque el eco escucha en 127.0.0.1,
	// el destino loopback se rechaza con OPEN_FAIL.
	base, cliente := arrancar(t, 0)
	escritor, lector, _ := abrirStream(t, base, cliente)

	enviar(t, escritor, trama(1, 9, destinoIPv4("127.0.0.1", puertoEco)))
	tipo, streamID, _ := leerTrama(t, lector)
	if tipo != 5 || streamID != 9 {
		t.Fatalf("OPEN_FAIL = tipo %d stream %d, se esperaba 5/9",
			tipo, streamID)
	}
}

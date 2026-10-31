package scan

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type hijackWriter struct {
	*httptest.ResponseRecorder
	conn net.Conn
}

func (w hijackWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return w.conn, bufio.NewReadWriter(bufio.NewReader(w.conn), bufio.NewWriter(w.conn)), nil
}

func TestHTTPSGatewayWithInMemoryTLS(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test root"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, root, root, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(der)
	e, err := New(Options{Include: []string{"https://lab.example"}, Headers: http.Header{"Authorization": []string{"Bearer tls-session-secret"}}, Threads: 1, Rate: 1000, MaxPages: 1, MaxRequests: 10, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != "https://lab.example:443/ok" {
			t.Error("authority changed", r.URL)
		}
		if r.Header.Get("Authorization") != "Bearer tls-session-secret" {
			t.Error("configured authorization did not cross HTTPS gateway")
		}
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("gateway works"))}, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	g := &Gateway{engine: e, ca: ca, key: key, connections: map[net.Conn]bool{}}
	server, client := net.Pipe()
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	done := make(chan struct{})
	go func() {
		defer close(done)
		r := httptest.NewRequest("CONNECT", "https://lab.example:443", nil)
		r.Host = "lab.example:443"
		g.connect(hijackWriter{httptest.NewRecorder(), server}, r)
	}()
	reader := bufio.NewReader(client)
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if line == "\r\n" {
			break
		}
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	secure := tls.Client(client, &tls.Config{RootCAs: pool, ServerName: "lab.example", MinVersion: tls.VersionTLS12})
	if err = secure.Handshake(); err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest("GET", "https://lab.example/ok", nil)
	if err = req.Write(secure); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(secure), req)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != 200 || string(body) != "gateway works" {
		t.Fatal(response.StatusCode, string(body), err)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("gateway did not stop")
	}
}

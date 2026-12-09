package webui

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"os"
	"testing"
)

func TestSelfSignedCertificateReusedAndBoundToRequestedHost(t *testing.T) {
	home := t.TempDir()
	cert, key, err := SelfSignedCertificate(home, "192.0.2.10")
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(key)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("private key mode: %v %v", info, err)
	}
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := leaf.VerifyHostname("192.0.2.10"); err != nil {
		t.Fatal(err)
	}
	if got, _, err := SelfSignedCertificate(home, "192.0.2.10"); err != nil || got != cert {
		t.Fatalf("reuse: %s %v", got, err)
	}
	if _, _, err := SelfSignedCertificate(home, "other.example"); err == nil {
		t.Fatal("reused certificate for wrong host")
	}
	if _, _, err := SelfSignedCertificate(t.TempDir(), net.IPv4zero.String()); err == nil {
		t.Fatal("wildcard bind address accepted as certificate host")
	}
}

package webui

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// SelfSignedCertificate creates a user-local development certificate once.
// Existing material is reused, never silently replaced.
func SelfSignedCertificate(home, name string) (string, string, error) {
	dir := filepath.Join(home, "ui", "tls")
	certPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	certInfo, certErr := os.Stat(certPath)
	keyInfo, keyErr := os.Stat(keyPath)
	if certErr == nil && keyErr == nil {
		if certInfo.Mode().Perm()&0022 != 0 || keyInfo.Mode().Perm()&0077 != 0 {
			return "", "", errors.New("self-signed TLS files have unsafe permissions")
		}
		pair, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return "", "", err
		}
		leaf, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			return "", "", err
		}
		if name != "" {
			if err := leaf.VerifyHostname(name); err != nil {
				return "", "", fmt.Errorf("existing self-signed certificate does not cover --tls-host %q: %w", name, err)
			}
		}
		return certPath, keyPath, nil
	}
	if (!errors.Is(certErr, os.ErrNotExist) && certErr != nil) || (!errors.Is(keyErr, os.ErrNotExist) && keyErr != nil) {
		return "", "", errors.New("cannot inspect TLS files")
	}
	if certErr == nil || keyErr == nil {
		return "", "", errors.New("incomplete self-signed TLS pair; repair the private TLS directory")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", "", err
	}
	if err := os.Chmod(dir, 0700); err != nil {
		return "", "", err
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return "", "", err
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "Anubis local UI"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(365 * 24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true, DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}}
	name = strings.TrimSpace(name)
	if name != "" {
		if strings.ContainsAny(name, "/\\:@ ") || strings.Contains(name, "*") {
			return "", "", fmt.Errorf("--tls-host must be one DNS name or IP address")
		}
		if ip := net.ParseIP(name); ip != nil && !ip.IsUnspecified() {
			template.IPAddresses = append(template.IPAddresses, ip)
		} else if ip != nil {
			return "", "", fmt.Errorf("--tls-host must be the address clients use, not a wildcard bind address")
		} else if validDNSName(name) {
			template.DNSNames = append(template.DNSNames, name)
		} else {
			return "", "", fmt.Errorf("invalid --tls-host")
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &priv.PublicKey, priv)
	if err != nil {
		return "", "", err
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return "", "", err
	}
	keyFile, err := os.OpenFile(keyPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return "", "", err
	}
	if err = pem.Encode(keyFile, &pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}); err != nil {
		_ = keyFile.Close()
		return "", "", err
	}
	if err = keyFile.Close(); err != nil {
		return "", "", err
	}
	certFile, err := os.OpenFile(certPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if err != nil {
		return "", "", err
	}
	if err = pem.Encode(certFile, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
		_ = certFile.Close()
		return "", "", err
	}
	if err = certFile.Close(); err != nil {
		return "", "", err
	}
	return certPath, keyPath, nil
}

func validDNSName(name string) bool {
	if len(name) > 253 || name == "" {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if c != '-' && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') {
				return false
			}
		}
	}
	return true
}

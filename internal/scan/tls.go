package scan

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
)

// maxTLSCAFileBytes bounds the private/enterprise CA bundle an operator may load.
const maxTLSCAFileBytes = 1 << 20

// buildTLSConfig derives the client TLS policy for one scan.
//
// Verification is on by default. A supplied CA file replaces the system root
// store for this scan only, which is what internal/enterprise targets with a
// private PKI need. Disabling verification is explicit, never implicit, and the
// result records it so the evidence can never be read as normal production proof.
func buildTLSConfig(caFile string, insecure bool) (*tls.Config, bool, error) {
	if caFile == "" && !insecure {
		return nil, false, nil
	}
	config := &tls.Config{MinVersion: tls.VersionTLS12}
	customCA := false
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, false, fmt.Errorf("read TLS CA file: %w", err)
		}
		if len(pem) == 0 || len(pem) > maxTLSCAFileBytes {
			return nil, false, fmt.Errorf("TLS CA file must be 1..%d bytes", maxTLSCAFileBytes)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, false, fmt.Errorf("TLS CA file contains no usable PEM certificate")
		}
		config.RootCAs = pool
		customCA = true
	}
	if insecure {
		config.InsecureSkipVerify = true
	}
	return config, customCA, nil
}

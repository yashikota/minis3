package minis3

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestRunAddrTLS(t *testing.T) {
	t.Parallel()
	// Use Go's local test certificate, without disabling verification.
	sample := httptest.NewTLSServer(http.NotFoundHandler())
	pair := sample.TLS.Certificates[0]
	trust := x509.NewCertPool()
	trust.AddCert(sample.Certificate())
	sample.Close()
	dir := t.TempDir()
	cert, key := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if _, err := RunAddrTLS("127.0.0.1:0", cert, key); err == nil {
		t.Fatal("missing key pair accepted")
	}
	der, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	for path, block := range map[string]*pem.Block{cert: {Type: "CERTIFICATE", Bytes: pair.Certificate[0]}, key: {Type: "PRIVATE KEY", Bytes: der}} {
		if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, mixed := range []bool{false, true} {
		var server *Minis3
		var err error
		if mixed {
			server, err = RunLocalDualProtocol(0, cert, key)
		} else {
			server, err = RunAddrTLS("127.0.0.1:0", cert, key)
		}
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = server.Close() }()
		client := &http.Client{
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS12},
			},
		}
		res, err := client.Get("https://" + server.Addr() + "/health")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		if res.StatusCode != 200 || res.TLS == nil || len(res.TLS.VerifiedChains) == 0 {
			t.Fatalf("unexpected TLS response: %v", res)
		}
		if mixed {
			base := "http://" + server.Addr()
			resp, err := client.Get(base + "/health")
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != 200 || resp.TLS != nil {
				t.Fatal(resp.Status)
			}
			req, _ := http.NewRequest("GET", base+"/bucket/item", nil)
			req.Header.Set("x-amz-server-side-encryption-customer-key", "key")
			resp, err = client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != 400 {
				t.Fatal(resp.Status)
			}
		}
	}
}

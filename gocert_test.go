package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"software.sslmate.com/src/go-pkcs12"
)

func TestLoadPEM(t *testing.T) {
	_, _, leaf, leafKey := makeTestChain(t)
	data := leafPEM(leaf, leafKey)

	bundle, err := Load(data, LoadOptions{Name: "chain.pem"})
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if bundle.Format != "PEM" {
		t.Errorf("Format = %q, want PEM", bundle.Format)
	}
	if len(bundle.Certificates) != 1 {
		t.Fatalf("len(Certificates) = %d, want 1", len(bundle.Certificates))
	}
	if len(bundle.PrivateKeys) != 1 {
		t.Fatalf("len(PrivateKeys) = %d, want 1", len(bundle.PrivateKeys))
	}
	if got := bundle.PrivateKeys[0].Kind; got != "ECDSA" {
		t.Errorf("key kind = %q, want ECDSA", got)
	}
	if got := bundle.PrivateKeys[0].CertIndex; got != 1 {
		t.Errorf("key CertIndex = %d, want 1", got)
	}
}

func TestLoadDER(t *testing.T) {
	_, _, leaf, _ := makeTestChain(t)

	bundle, err := Load(leaf.Raw, LoadOptions{Name: "cert.der"})
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if bundle.Format != "DER" {
		t.Errorf("Format = %q, want DER", bundle.Format)
	}
	if len(bundle.Certificates) != 1 {
		t.Fatalf("len(Certificates) = %d, want 1", len(bundle.Certificates))
	}
	if got := bundle.Certificates[0].Subject.CommonName; got != "leaf.example.com" {
		t.Errorf("CommonName = %q, want leaf.example.com", got)
	}
}

func TestLoadPKCS12(t *testing.T) {
	ca, _, leaf, leafKey := makeTestChain(t)

	pfx, err := pkcs12.Modern.Encode(leafKey, leaf, []*x509.Certificate{ca}, "s3cret")
	if err != nil {
		t.Fatalf("Encode PKCS#12: %v", err)
	}

	bundle, err := Load(pfx, LoadOptions{Password: "s3cret", Name: "bundle.p12"})
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if bundle.Format != "PKCS#12" {
		t.Errorf("Format = %q, want PKCS#12", bundle.Format)
	}
	if len(bundle.Certificates) != 2 {
		t.Fatalf("len(Certificates) = %d, want 2", len(bundle.Certificates))
	}
	if len(bundle.PrivateKeys) != 1 {
		t.Fatalf("len(PrivateKeys) = %d, want 1", len(bundle.PrivateKeys))
	}
	if got := bundle.PrivateKeys[0].CertIndex; got != 1 {
		t.Errorf("key CertIndex = %d, want 1", got)
	}
}

func TestLoadPKCS12WrongPassword(t *testing.T) {
	ca, _, leaf, leafKey := makeTestChain(t)
	pfx, err := pkcs12.Modern.Encode(leafKey, leaf, []*x509.Certificate{ca}, "s3cret")
	if err != nil {
		t.Fatalf("Encode PKCS#12: %v", err)
	}

	_, err = Load(pfx, LoadOptions{Password: "wrong", Name: "bundle.p12"})
	if err == nil {
		t.Fatal("Load() error = nil, want incorrect password error")
	}
	if !strings.Contains(err.Error(), "incorrect password") {
		t.Errorf("error = %q, want mention of incorrect password", err)
	}
}

func TestLoadPKCS12TrustStore(t *testing.T) {
	ca, _, leaf, _ := makeTestChain(t)

	trust, err := pkcs12.Modern.EncodeTrustStore([]*x509.Certificate{ca, leaf}, "trust")
	if err != nil {
		t.Fatalf("EncodeTrustStore: %v", err)
	}
	bundle, err := Load(trust, LoadOptions{Password: "trust", Name: "trust.p12"})
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if len(bundle.Certificates) != 2 {
		t.Fatalf("len(Certificates) = %d, want 2", len(bundle.Certificates))
	}
	if len(bundle.PrivateKeys) != 0 {
		t.Errorf("len(PrivateKeys) = %d, want 0", len(bundle.PrivateKeys))
	}
}

func TestLoadForcedFormatMismatch(t *testing.T) {
	_, _, leaf, _ := makeTestChain(t)
	pemData := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})

	if _, err := Load(pemData, LoadOptions{Format: "der"}); err == nil {
		t.Error("Load(DER format, PEM data) error = nil, want error")
	}
	if _, err := Load(leaf.Raw, LoadOptions{Format: "pem"}); err == nil {
		t.Error("Load(PEM format, DER data) error = nil, want error")
	}
}

func TestLoadCSR(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "request.example.com"},
		DNSNames: []string{"request.example.com"},
	}, key)
	if err != nil {
		t.Fatalf("CreateCertificateRequest: %v", err)
	}

	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	bundle, err := Load(data, LoadOptions{Name: "request.csr"})
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if len(bundle.CSRs) != 1 {
		t.Fatalf("len(CSRs) = %d, want 1", len(bundle.CSRs))
	}
	if err := bundle.CSRs[0].CheckSignature(); err != nil {
		t.Errorf("CSR signature check: %v", err)
	}
}

func TestLoadPKCS12LegacyAndPasswordless(t *testing.T) {
	ca, _, leaf, leafKey := makeTestChain(t)

	cases := []struct {
		name     string
		encoder  *pkcs12.Encoder
		password string
	}{
		{"legacy-rc2", pkcs12.LegacyRC2, "legacy-pass"},
		{"passwordless", pkcs12.Passwordless, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pfx, err := tc.encoder.Encode(leafKey, leaf, []*x509.Certificate{ca}, tc.password)
			if err != nil {
				t.Fatalf("Encode: %v", err)
			}
			bundle, err := Load(pfx, LoadOptions{Password: tc.password, Name: "test.p12"})
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if len(bundle.Certificates) != 2 || len(bundle.PrivateKeys) != 1 {
				t.Fatalf("got %d certs, %d keys; want 2 certs, 1 key",
					len(bundle.Certificates), len(bundle.PrivateKeys))
			}
		})
	}
}

func TestLoadLegacyEncryptedPEM(t *testing.T) {
	_, _, leaf, leafKey := makeTestChain(t)
	keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	encrypted, err := x509.EncryptPEMBlock(rand.Reader, "PRIVATE KEY", keyDER, []byte("pem-pass"), x509.PEMCipherAES256)
	if err != nil {
		t.Fatalf("EncryptPEMBlock: %v", err)
	}
	data := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}),
		pem.EncodeToMemory(encrypted)...)

	bundle, err := Load(data, LoadOptions{Name: "encrypted.pem"})
	if err != nil {
		t.Fatalf("Load without password: %v", err)
	}
	if len(bundle.PrivateKeys) != 1 || !bundle.PrivateKeys[0].Encrypted || bundle.PrivateKeys[0].Key != nil {
		t.Fatalf("encrypted key not marked as encrypted: %+v", bundle.PrivateKeys)
	}

	bundle, err = Load(data, LoadOptions{Password: "pem-pass", Name: "encrypted.pem"})
	if err != nil {
		t.Fatalf("Load with password: %v", err)
	}
	if len(bundle.PrivateKeys) != 1 || bundle.PrivateKeys[0].Key == nil {
		t.Fatalf("key was not decrypted: %+v", bundle.PrivateKeys)
	}
	if bundle.PrivateKeys[0].CertIndex != 1 {
		t.Errorf("CertIndex = %d, want 1", bundle.PrivateKeys[0].CertIndex)
	}
}

func TestRunTextAndJSON(t *testing.T) {
	_, _, leaf, leafKey := makeTestChain(t)
	path := filepath.Join(t.TempDir(), "leaf.pem")
	if err := os.WriteFile(path, leafPEM(leaf, leafKey), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	var stdout, stderr bytes.Buffer
	if code := run([]string{path}, strings.NewReader(""), &stdout, &stderr); code != 0 {
		t.Fatalf("run() code = %d, stderr = %s", code, stderr.String())
	}
	text := stdout.String()
	for _, want := range []string{
		"Format:         PEM",
		"Certificate [1]",
		"leaf.example.com",
		"Subject Alt Names",
		"SHA-256 Fingerprint",
		"Private Key [1]",
		"Matches Certificate:       [1]",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("text output missing %q\n%s", want, text)
		}
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"-json", path}, strings.NewReader(""), &stdout, &stderr); code != 0 {
		t.Fatalf("run(-json) code = %d, stderr = %s", code, stderr.String())
	}
	var report jsonReport
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("Unmarshal JSON: %v\n%s", err, stdout.String())
	}
	if report.Format != "PEM" {
		t.Errorf("JSON format = %q, want PEM", report.Format)
	}
	if len(report.Certificates) != 1 {
		t.Fatalf("JSON certificates = %d, want 1", len(report.Certificates))
	}
	cert := report.Certificates[0]
	if cert.MatchesPrivateKey != 1 {
		t.Errorf("MatchesPrivateKey = %d, want 1", cert.MatchesPrivateKey)
	}
	if cert.SHA256Fingerprint == "" {
		t.Error("SHA256Fingerprint is empty")
	}
	if _, err := time.Parse(time.RFC3339, cert.NotAfter); err != nil {
		t.Errorf("NotAfter = %q is not RFC3339: %v", cert.NotAfter, err)
	}
	if cert.PEM == "" || !strings.Contains(cert.PEM, "BEGIN CERTIFICATE") {
		t.Error("JSON PEM is missing certificate armor")
	}
}

func TestRunStdin(t *testing.T) {
	_, _, leaf, _ := makeTestChain(t)
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})

	var stdout, stderr bytes.Buffer
	if code := run([]string{"-"}, bytes.NewReader(data), &stdout, &stderr); code != 0 {
		t.Fatalf("run() code = %d, stderr = %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "File:           <stdin>") {
		t.Errorf("stdin output missing file name:\n%s", stdout.String())
	}
}

func TestRunUsageError(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run(nil, strings.NewReader(""), &stdout, &stderr); code != 2 {
		t.Errorf("run() code = %d, want 2", code)
	}
	if !strings.Contains(stderr.String(), "Usage:") {
		t.Errorf("stderr = %q, want usage text", stderr.String())
	}
}

func TestRunHelp(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"-h"}, strings.NewReader(""), &stdout, &stderr); code != 0 {
		t.Errorf("run(-h) code = %d, want 0", code)
	}
	if !strings.Contains(stdout.String(), "Usage:") {
		t.Errorf("stdout = %q, want usage text", stdout.String())
	}
	if stderr.Len() != 0 {
		t.Errorf("stderr = %q, want empty", stderr.String())
	}
}

func makeTestChain(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey, *x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	now := time.Now()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey CA: %v", err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Gocert Test Root CA", Organization: []string{"Gocert"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          []byte{0x01, 0x02, 0x03, 0x04},
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("CreateCertificate CA: %v", err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("ParseCertificate CA: %v", err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey leaf: %v", err)
	}
	leafTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "leaf.example.com", Organization: []string{"Gocert"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(12 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"leaf.example.com", "www.leaf.example.com"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		EmailAddresses:        []string{"admin@example.com"},
		SubjectKeyId:          []byte{0x05, 0x06, 0x07, 0x08},
		AuthorityKeyId:        ca.SubjectKeyId,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("CreateCertificate leaf: %v", err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatalf("ParseCertificate leaf: %v", err)
	}
	return ca, caKey, leaf, leafKey
}

func leafPEM(leaf *x509.Certificate, key *ecdsa.PrivateKey) []byte {
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		panic(err)
	}
	var buf bytes.Buffer
	buf.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}))
	buf.Write(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	return buf.Bytes()
}

package main

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	"software.sslmate.com/src/go-pkcs12"
)

// LoadOptions controls how input data is decoded.
type LoadOptions struct {
	// Format is one of "auto", "pem", "der" or "p12". Empty means "auto".
	Format string
	// Password is used for PKCS#12 files and legacy encrypted PEM keys.
	Password string
	// Name is the display name of the input (usually the file name).
	Name string
}

// Bundle is the decoded content of an input file.
type Bundle struct {
	Name         string
	Format       string
	Certificates []*x509.Certificate
	PrivateKeys  []*PrivateKeyInfo
	PublicKeys   []*PublicKeyInfo
	CSRs         []*x509.CertificateRequest
	CRLs         []*x509.RevocationList
	Skipped      []string
}

// PrivateKeyInfo describes a decoded (or still encrypted) private key.
type PrivateKeyInfo struct {
	Key       crypto.PrivateKey
	Kind      string
	Bits      int
	Curve     string
	Encrypted bool
	Source    string
	// CertIndex is the 1-based index of the certificate whose public key
	// matches this private key, or 0 if there is no match.
	CertIndex int
}

// PublicKeyInfo describes a decoded public key.
type PublicKeyInfo struct {
	Key    crypto.PublicKey
	Kind   string
	Bits   int
	Curve  string
	Source string
}

// Load decodes certificate data in PEM, DER or PKCS#12 format.
func Load(data []byte, opts LoadOptions) (*Bundle, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, errors.New("input is empty")
	}

	switch normalizeFormat(opts.Format) {
	case "pem":
		return loadPEM(data, opts)
	case "der":
		return loadDER(data, opts)
	case "pkcs12":
		return loadPKCS12(data, opts)
	case "auto":
		// PEM is unambiguous, so trust the armor if it is present.
		if isPEM(data) {
			return loadPEM(data, opts)
		}
		derBundle, derErr := loadDER(data, opts)
		if derErr == nil {
			return derBundle, nil
		}
		p12Bundle, p12Err := loadPKCS12(data, opts)
		if p12Err == nil {
			return p12Bundle, nil
		}
		return nil, fmt.Errorf("unable to parse %q:\n  DER: %v\n  %v", opts.Name, derErr, p12Err)
	default:
		return nil, fmt.Errorf("unknown format %q (want auto, pem, der or p12)", opts.Format)
	}
}

func normalizeFormat(format string) string {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "auto":
		return "auto"
	case "pem":
		return "pem"
	case "der":
		return "der"
	case "p12", "pfx", "pkcs12", "pkcs#12":
		return "pkcs12"
	default:
		return strings.ToLower(strings.TrimSpace(format))
	}
}

func isPEM(data []byte) bool {
	return bytes.Contains(data, []byte("-----BEGIN "))
}

func loadPEM(data []byte, opts LoadOptions) (*Bundle, error) {
	bundle := &Bundle{Name: opts.Name, Format: "PEM"}
	rest := data
	blocks := 0

	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		blocks++

		switch block.Type {
		case "CERTIFICATE", "X509 CERTIFICATE", "TRUSTED CERTIFICATE":
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("parse PEM block %q: %w", block.Type, err)
			}
			bundle.Certificates = append(bundle.Certificates, cert)

		case "CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST":
			csr, err := x509.ParseCertificateRequest(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("parse PEM block %q: %w", block.Type, err)
			}
			bundle.CSRs = append(bundle.CSRs, csr)

		case "X509 CRL", "CRL":
			crl, err := x509.ParseRevocationList(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("parse PEM block %q: %w", block.Type, err)
			}
			bundle.CRLs = append(bundle.CRLs, crl)

		case "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY",
			"ENCRYPTED PRIVATE KEY", "DSA PRIVATE KEY", "OPENSSH PRIVATE KEY":
			key, err := parsePEMPrivateKey(block, opts.Password)
			if err != nil {
				return nil, err
			}
			bundle.PrivateKeys = append(bundle.PrivateKeys, key)

		case "PUBLIC KEY", "RSA PUBLIC KEY":
			key, err := parsePublicKeyDER(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("parse PEM block %q: %w", block.Type, err)
			}
			bundle.addPublicKey(key, block.Type)

		default:
			bundle.Skipped = append(bundle.Skipped, block.Type)
		}
	}

	if blocks == 0 {
		return nil, errors.New("no PEM blocks found")
	}
	if !bundle.hasContent() {
		skipped := "none"
		if len(bundle.Skipped) > 0 {
			skipped = strings.Join(uniqueStrings(bundle.Skipped), ", ")
		}
		return nil, fmt.Errorf("no supported certificates, keys or requests found in PEM input (skipped blocks: %s)", skipped)
	}
	bundle.matchKeys()
	return bundle, nil
}

func parsePEMPrivateKey(block *pem.Block, password string) (*PrivateKeyInfo, error) {
	if block.Type == "ENCRYPTED PRIVATE KEY" {
		// PKCS#8 encrypted keys are not supported by the Go standard library.
		return &PrivateKeyInfo{Kind: "PKCS#8", Encrypted: true, Source: block.Type}, nil
	}
	if block.Type == "OPENSSH PRIVATE KEY" {
		return &PrivateKeyInfo{Kind: "OpenSSH", Encrypted: false, Source: block.Type}, nil
	}

	if isLegacyEncryptedPEM(block) {
		if password == "" {
			return &PrivateKeyInfo{
				Kind:      legacyKeyKind(block.Type),
				Encrypted: true,
				Source:    block.Type,
			}, nil
		}
		der, err := x509.DecryptPEMBlock(block, []byte(password))
		if err != nil {
			return nil, fmt.Errorf("decrypt %s: %w", block.Type, err)
		}
		block = &pem.Block{Type: block.Type, Bytes: der}
	}

	key, err := parsePrivateKeyDER(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse PEM block %q: %w", block.Type, err)
	}
	return newPrivateKeyInfo(key, block.Type), nil
}

func isLegacyEncryptedPEM(block *pem.Block) bool {
	return strings.Contains(strings.ToUpper(block.Headers["Proc-Type"]), "ENCRYPTED")
}

func legacyKeyKind(blockType string) string {
	switch blockType {
	case "RSA PRIVATE KEY":
		return "RSA"
	case "EC PRIVATE KEY":
		return "ECDSA"
	case "DSA PRIVATE KEY":
		return "DSA"
	default:
		return "Private key"
	}
}

func loadDER(data []byte, opts LoadOptions) (*Bundle, error) {
	bundle := &Bundle{Name: opts.Name, Format: "DER"}

	if certs, err := x509.ParseCertificates(data); err == nil && len(certs) > 0 {
		bundle.Certificates = certs
		bundle.matchKeys()
		return bundle, nil
	}
	if key, err := parsePrivateKeyDER(data); err == nil {
		bundle.PrivateKeys = append(bundle.PrivateKeys, newPrivateKeyInfo(key, "DER"))
		return bundle, nil
	}
	if key, err := parsePublicKeyDER(data); err == nil {
		bundle.addPublicKey(key, "DER")
		return bundle, nil
	}
	if csr, err := x509.ParseCertificateRequest(data); err == nil {
		bundle.CSRs = append(bundle.CSRs, csr)
		return bundle, nil
	}
	if crl, err := x509.ParseRevocationList(data); err == nil {
		bundle.CRLs = append(bundle.CRLs, crl)
		return bundle, nil
	}

	return nil, errors.New("not a DER certificate, private key, public key, CSR or CRL")
}

func loadPKCS12(data []byte, opts LoadOptions) (*Bundle, error) {
	bundle := &Bundle{Name: opts.Name, Format: "PKCS#12"}

	key, leaf, caCerts, err := pkcs12.DecodeChain(data, opts.Password)
	if err == nil {
		if leaf != nil {
			bundle.Certificates = append(bundle.Certificates, leaf)
		}
		bundle.Certificates = append(bundle.Certificates, caCerts...)
		if key != nil {
			bundle.PrivateKeys = append(bundle.PrivateKeys, newPrivateKeyInfo(key, "PKCS#12"))
		}
		bundle.matchKeys()
		return bundle, nil
	}

	// Trust stores contain only certificates and no private key.
	certs, trustErr := pkcs12.DecodeTrustStore(data, opts.Password)
	if trustErr == nil && len(certs) > 0 {
		bundle.Certificates = certs
		bundle.matchKeys()
		return bundle, nil
	}

	if errors.Is(err, pkcs12.ErrIncorrectPassword) || errors.Is(trustErr, pkcs12.ErrIncorrectPassword) {
		return nil, errors.New("PKCS#12: incorrect password")
	}
	return nil, fmt.Errorf("PKCS#12: %v", err)
}

func parsePrivateKeyDER(der []byte) (crypto.PrivateKey, error) {
	if key, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		return key, nil
	}
	if key, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return key, nil
	}
	if key, err := x509.ParseECPrivateKey(der); err == nil {
		return key, nil
	}
	return nil, errors.New("unrecognized private key encoding")
}

func parsePublicKeyDER(der []byte) (crypto.PublicKey, error) {
	if key, err := x509.ParsePKIXPublicKey(der); err == nil {
		return key, nil
	}
	if key, err := x509.ParsePKCS1PublicKey(der); err == nil {
		return key, nil
	}
	return nil, errors.New("unrecognized public key encoding")
}

func newPrivateKeyInfo(key crypto.PrivateKey, source string) *PrivateKeyInfo {
	kind, bits, curve := describeKey(key)
	return &PrivateKeyInfo{
		Key:    key,
		Kind:   kind,
		Bits:   bits,
		Curve:  curve,
		Source: source,
	}
}

func (b *Bundle) addPublicKey(key crypto.PublicKey, source string) {
	kind, bits, curve := describeKey(key)
	b.PublicKeys = append(b.PublicKeys, &PublicKeyInfo{
		Key:    key,
		Kind:   kind,
		Bits:   bits,
		Curve:  curve,
		Source: source,
	})
}

// matchKeys links private keys to certificates by comparing public keys.
func (b *Bundle) matchKeys() {
	for _, key := range b.PrivateKeys {
		if key.Key == nil {
			continue
		}
		signer, ok := key.Key.(crypto.Signer)
		if !ok {
			continue
		}
		pub := signer.Public()
		for i, cert := range b.Certificates {
			if publicKeysEqual(pub, cert.PublicKey) {
				key.CertIndex = i + 1
				break
			}
		}
	}
}

// keyForCertificate returns the 1-based index of the private key matching the
// 1-based certificate index, or 0 if no key matches.
func (b *Bundle) keyForCertificate(certIndex int) int {
	for i, key := range b.PrivateKeys {
		if key.CertIndex == certIndex {
			return i + 1
		}
	}
	return 0
}

func (b *Bundle) hasContent() bool {
	return len(b.Certificates) > 0 ||
		len(b.PrivateKeys) > 0 ||
		len(b.PublicKeys) > 0 ||
		len(b.CSRs) > 0 ||
		len(b.CRLs) > 0
}

func publicKeysEqual(a, b crypto.PublicKey) bool {
	if a == nil || b == nil {
		return false
	}
	aDER, errA := x509.MarshalPKIXPublicKey(a)
	bDER, errB := x509.MarshalPKIXPublicKey(b)
	return errA == nil && errB == nil && bytes.Equal(aDER, bDER)
}

func describeKey(key any) (kind string, bits int, curve string) {
	switch k := key.(type) {
	case *rsa.PrivateKey:
		return "RSA", k.N.BitLen(), ""
	case *rsa.PublicKey:
		return "RSA", k.N.BitLen(), ""
	case *ecdsa.PrivateKey:
		params := k.Curve.Params()
		return "ECDSA", params.BitSize, params.Name
	case *ecdsa.PublicKey:
		params := k.Curve.Params()
		return "ECDSA", params.BitSize, params.Name
	case ed25519.PrivateKey:
		return "Ed25519", 256, ""
	case ed25519.PublicKey:
		return "Ed25519", 256, ""
	case *ecdh.PrivateKey:
		return describeECDH(k.Curve(), k.PublicKey())
	case *ecdh.PublicKey:
		return describeECDH(k.Curve(), k)
	default:
		return fmt.Sprintf("%T", key), 0, ""
	}
}

func describeECDH(curve ecdh.Curve, pub *ecdh.PublicKey) (kind string, bits int, curveName string) {
	switch curve {
	case ecdh.X25519():
		return "X25519", 256, "X25519"
	case ecdh.P256():
		return "ECDH", 256, "P-256"
	case ecdh.P384():
		return "ECDH", 384, "P-384"
	case ecdh.P521():
		return "ECDH", 521, "P-521"
	default:
		return "ECDH", len(pub.Bytes()) * 8, ""
	}
}

func uniqueStrings(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	result := make([]string, 0, len(values))
	for _, v := range values {
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		result = append(result, v)
	}
	return result
}

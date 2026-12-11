package main

import (
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/url"
	"strings"
	"time"
)

type jsonReport struct {
	File                string            `json:"file"`
	Format              string            `json:"format"`
	Certificates        []jsonCertificate `json:"certificates"`
	PrivateKeys         []jsonPrivateKey  `json:"privateKeys,omitempty"`
	PublicKeys          []jsonPublicKey   `json:"publicKeys,omitempty"`
	CertificateRequests []jsonCSR         `json:"certificateRequests,omitempty"`
	CRLs                []jsonCRL         `json:"crls,omitempty"`
	Skipped             []string          `json:"skipped,omitempty"`
}

type jsonCertificate struct {
	Index                  int                  `json:"index"`
	Subject                string               `json:"subject"`
	Issuer                 string               `json:"issuer"`
	SerialNumber           string               `json:"serialNumber"`
	Version                int                  `json:"version"`
	NotBefore              string               `json:"notBefore"`
	NotAfter               string               `json:"notAfter"`
	Expired                bool                 `json:"expired"`
	NotYetValid            bool                 `json:"notYetValid"`
	SignatureAlgorithm     string               `json:"signatureAlgorithm"`
	PublicKeyAlgorithm     string               `json:"publicKeyAlgorithm"`
	PublicKeySize          int                  `json:"publicKeySize,omitempty"`
	PublicKeyCurve         string               `json:"publicKeyCurve,omitempty"`
	SubjectAltNames        jsonSANs             `json:"subjectAltNames"`
	KeyUsage               []string             `json:"keyUsage"`
	ExtendedKeyUsage       []string             `json:"extendedKeyUsage"`
	BasicConstraints       jsonBasicConstraints `json:"basicConstraints"`
	SubjectKeyID           string               `json:"subjectKeyId,omitempty"`
	AuthorityKeyID         string               `json:"authorityKeyId,omitempty"`
	SHA1Fingerprint        string               `json:"sha1Fingerprint"`
	SHA256Fingerprint      string               `json:"sha256Fingerprint"`
	CRLDistributionPoints  []string             `json:"crlDistributionPoints,omitempty"`
	OCSPServers            []string             `json:"ocspServers,omitempty"`
	IssuingCertificateURLs []string             `json:"issuingCertificateUrls,omitempty"`
	SelfSigned             bool                 `json:"selfSigned"`
	MatchesPrivateKey      int                  `json:"matchesPrivateKey,omitempty"`
	PEM                    string               `json:"pem"`
}

type jsonSANs struct {
	DNS   []string `json:"dns,omitempty"`
	IP    []string `json:"ip,omitempty"`
	Email []string `json:"email,omitempty"`
	URI   []string `json:"uri,omitempty"`
}

type jsonBasicConstraints struct {
	CA      bool `json:"ca"`
	PathLen *int `json:"pathLen,omitempty"`
}

type jsonPrivateKey struct {
	Index              int    `json:"index"`
	Type               string `json:"type"`
	Size               int    `json:"size,omitempty"`
	Curve              string `json:"curve,omitempty"`
	Encrypted          bool   `json:"encrypted"`
	Source             string `json:"source"`
	MatchesCertificate int    `json:"matchesCertificate,omitempty"`
}

type jsonPublicKey struct {
	Index  int    `json:"index"`
	Type   string `json:"type"`
	Size   int    `json:"size,omitempty"`
	Curve  string `json:"curve,omitempty"`
	Source string `json:"source"`
}

type jsonCSR struct {
	Index              int      `json:"index"`
	Subject            string   `json:"subject"`
	SignatureAlgorithm string   `json:"signatureAlgorithm"`
	PublicKeyAlgorithm string   `json:"publicKeyAlgorithm"`
	PublicKeySize      int      `json:"publicKeySize,omitempty"`
	PublicKeyCurve     string   `json:"publicKeyCurve,omitempty"`
	SubjectAltNames    jsonSANs `json:"subjectAltNames"`
	SignatureValid     bool     `json:"signatureValid"`
	PEM                string   `json:"pem"`
}

type jsonCRL struct {
	Index               int    `json:"index"`
	Issuer              string `json:"issuer"`
	ThisUpdate          string `json:"thisUpdate"`
	NextUpdate          string `json:"nextUpdate,omitempty"`
	SignatureAlgorithm  string `json:"signatureAlgorithm"`
	RevokedCertificates int    `json:"revokedCertificates"`
}

// WriteJSON renders the bundle as indented JSON.
func WriteJSON(w io.Writer, bundle *Bundle) error {
	report := buildJSONReport(bundle)
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	encoder.SetEscapeHTML(false)
	return encoder.Encode(report)
}

func buildJSONReport(bundle *Bundle) jsonReport {
	report := jsonReport{
		File:         bundle.Name,
		Format:       bundle.Format,
		Certificates: make([]jsonCertificate, 0, len(bundle.Certificates)),
		Skipped:      uniqueStrings(bundle.Skipped),
	}

	for i, cert := range bundle.Certificates {
		report.Certificates = append(report.Certificates, newJSONCertificate(i+1, cert, bundle.keyForCertificate(i+1)))
	}
	for i, key := range bundle.PrivateKeys {
		report.PrivateKeys = append(report.PrivateKeys, jsonPrivateKey{
			Index:              i + 1,
			Type:               key.Kind,
			Size:               key.Bits,
			Curve:              key.Curve,
			Encrypted:          key.Encrypted,
			Source:             key.Source,
			MatchesCertificate: key.CertIndex,
		})
	}
	for i, key := range bundle.PublicKeys {
		report.PublicKeys = append(report.PublicKeys, jsonPublicKey{
			Index:  i + 1,
			Type:   key.Kind,
			Size:   key.Bits,
			Curve:  key.Curve,
			Source: key.Source,
		})
	}
	for i, csr := range bundle.CSRs {
		report.CertificateRequests = append(report.CertificateRequests, newJSONCSR(i+1, csr))
	}
	for i, crl := range bundle.CRLs {
		report.CRLs = append(report.CRLs, newJSONCRL(i+1, crl))
	}

	return report
}

func newJSONCertificate(index int, cert *x509.Certificate, keyIndex int) jsonCertificate {
	now := time.Now()
	kind, bits, curve := describeKey(cert.PublicKey)

	result := jsonCertificate{
		Index:                  index,
		Subject:                cert.Subject.String(),
		Issuer:                 cert.Issuer.String(),
		SerialNumber:           "0x" + strings.ToUpper(cert.SerialNumber.Text(16)),
		Version:                cert.Version,
		NotBefore:              cert.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:               cert.NotAfter.UTC().Format(time.RFC3339),
		Expired:                now.After(cert.NotAfter),
		NotYetValid:            now.Before(cert.NotBefore),
		SignatureAlgorithm:     cert.SignatureAlgorithm.String(),
		PublicKeyAlgorithm:     kind,
		PublicKeySize:          bits,
		PublicKeyCurve:         curve,
		SubjectAltNames:        newJSONSANs(cert.DNSNames, cert.IPAddresses, cert.EmailAddresses, cert.URIs),
		KeyUsage:               nonNilStrings(keyUsageNames(cert.KeyUsage)),
		ExtendedKeyUsage:       nonNilStrings(extendedKeyUsageNames(cert)),
		BasicConstraints:       newJSONBasicConstraints(cert),
		SubjectKeyID:           emptyToOmit(colonHex(cert.SubjectKeyId)),
		AuthorityKeyID:         emptyToOmit(colonHex(cert.AuthorityKeyId)),
		SHA1Fingerprint:        fingerprint(sha1.New(), cert.Raw),
		SHA256Fingerprint:      fingerprint(sha256.New(), cert.Raw),
		CRLDistributionPoints:  cert.CRLDistributionPoints,
		OCSPServers:            cert.OCSPServer,
		IssuingCertificateURLs: cert.IssuingCertificateURL,
		SelfSigned:             isSelfSigned(cert),
		MatchesPrivateKey:      keyIndex,
		PEM:                    certPEM(cert),
	}
	return result
}

func newJSONSANs(dns []string, ips []net.IP, emails []string, uris []*url.URL) jsonSANs {
	result := jsonSANs{
		DNS:   dns,
		Email: emails,
	}
	for _, ip := range ips {
		result.IP = append(result.IP, ip.String())
	}
	for _, uri := range uris {
		result.URI = append(result.URI, uri.String())
	}
	return result
}

func newJSONCSR(index int, csr *x509.CertificateRequest) jsonCSR {
	kind, bits, curve := describeKey(csr.PublicKey)
	return jsonCSR{
		Index:              index,
		Subject:            csr.Subject.String(),
		SignatureAlgorithm: csr.SignatureAlgorithm.String(),
		PublicKeyAlgorithm: kind,
		PublicKeySize:      bits,
		PublicKeyCurve:     curve,
		SubjectAltNames:    newJSONSANs(csr.DNSNames, csr.IPAddresses, csr.EmailAddresses, csr.URIs),
		SignatureValid:     csr.CheckSignature() == nil,
		PEM:                pemString("CERTIFICATE REQUEST", csr.Raw),
	}
}

func newJSONCRL(index int, crl *x509.RevocationList) jsonCRL {
	result := jsonCRL{
		Index:               index,
		Issuer:              crl.Issuer.String(),
		ThisUpdate:          crl.ThisUpdate.UTC().Format(time.RFC3339),
		SignatureAlgorithm:  crl.SignatureAlgorithm.String(),
		RevokedCertificates: len(crl.RevokedCertificateEntries),
	}
	if !crl.NextUpdate.IsZero() {
		result.NextUpdate = crl.NextUpdate.UTC().Format(time.RFC3339)
	}
	return result
}

func newJSONBasicConstraints(cert *x509.Certificate) jsonBasicConstraints {
	result := jsonBasicConstraints{CA: cert.IsCA}
	if cert.IsCA {
		switch {
		case cert.MaxPathLenZero:
			pathLen := 0
			result.PathLen = &pathLen
		case cert.MaxPathLen > 0:
			pathLen := cert.MaxPathLen
			result.PathLen = &pathLen
		}
	}
	return result
}

func certPEM(cert *x509.Certificate) string {
	return pemString("CERTIFICATE", cert.Raw)
}

func pemString(blockType string, der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der}))
}

func nonNilStrings(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}

func emptyToOmit(value string) string {
	if value == "(none)" {
		return ""
	}
	return value
}

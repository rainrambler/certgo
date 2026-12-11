package main

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"hash"
	"io"
	"strings"
	"time"
)

// WriteText renders the bundle in a human-readable form.
func WriteText(w io.Writer, bundle *Bundle) error {
	now := time.Now()
	buf := &bytes.Buffer{}

	fmt.Fprintf(buf, "File:           %s\n", bundle.Name)
	fmt.Fprintf(buf, "Format:         %s\n", bundle.Format)
	fmt.Fprintf(buf, "Certificates:   %d\n", len(bundle.Certificates))
	if len(bundle.PrivateKeys) > 0 {
		fmt.Fprintf(buf, "Private keys:   %d\n", len(bundle.PrivateKeys))
	}
	if len(bundle.PublicKeys) > 0 {
		fmt.Fprintf(buf, "Public keys:    %d\n", len(bundle.PublicKeys))
	}
	if len(bundle.CSRs) > 0 {
		fmt.Fprintf(buf, "Requests:       %d\n", len(bundle.CSRs))
	}
	if len(bundle.CRLs) > 0 {
		fmt.Fprintf(buf, "CRLs:           %d\n", len(bundle.CRLs))
	}

	for i, cert := range bundle.Certificates {
		renderCertificate(buf, i+1, cert, bundle.keyForCertificate(i+1), now)
	}
	for i, key := range bundle.PrivateKeys {
		renderPrivateKey(buf, i+1, key)
	}
	for i, key := range bundle.PublicKeys {
		renderPublicKey(buf, i+1, key)
	}
	for i, csr := range bundle.CSRs {
		renderCSR(buf, i+1, csr)
	}
	for i, crl := range bundle.CRLs {
		renderCRL(buf, i+1, crl)
	}

	if len(bundle.Skipped) > 0 {
		fmt.Fprintf(buf, "\nSkipped PEM blocks: %s\n", strings.Join(uniqueStrings(bundle.Skipped), ", "))
	}

	_, err := w.Write(buf.Bytes())
	return err
}

func renderCertificate(buf *bytes.Buffer, index int, cert *x509.Certificate, keyIndex int, now time.Time) {
	role := "end-entity"
	if cert.IsCA {
		role = "CA"
	}
	if keyIndex > 0 {
		role += fmt.Sprintf(", private key [%d]", keyIndex)
	}

	fmt.Fprintf(buf, "\nCertificate [%d] (%s)\n", index, role)

	field(buf, "Subject", cert.Subject.String())
	field(buf, "Issuer", cert.Issuer.String())
	field(buf, "Serial Number", fmt.Sprintf("0x%X", cert.SerialNumber))
	field(buf, "Version", fmt.Sprintf("%d", cert.Version))
	field(buf, "Not Before", formatTime(cert.NotBefore))
	field(buf, "Not After", formatTime(cert.NotAfter))
	field(buf, "Validity", validityDescription(cert, now))
	field(buf, "Signature Algorithm", cert.SignatureAlgorithm.String())

	kind, bits, curve := describeKey(cert.PublicKey)
	field(buf, "Public Key", keyTypeString(kind, bits, curve))

	if sans := subjectAltNames(cert); len(sans) > 0 {
		field(buf, "Subject Alt Names", strings.Join(sans, ", "))
	} else {
		field(buf, "Subject Alt Names", "(none)")
	}

	if usages := keyUsageNames(cert.KeyUsage); len(usages) > 0 {
		field(buf, "Key Usage", strings.Join(usages, ", "))
	} else {
		field(buf, "Key Usage", "(none)")
	}

	if usages := extendedKeyUsageNames(cert); len(usages) > 0 {
		field(buf, "Extended Key Usage", strings.Join(usages, ", "))
	} else {
		field(buf, "Extended Key Usage", "(none)")
	}

	field(buf, "Basic Constraints", basicConstraintsDescription(cert))
	field(buf, "Subject Key ID", colonHex(cert.SubjectKeyId))
	field(buf, "Authority Key ID", colonHex(cert.AuthorityKeyId))
	field(buf, "SHA-1 Fingerprint", fingerprint(sha1.New(), cert.Raw))
	field(buf, "SHA-256 Fingerprint", fingerprint(sha256.New(), cert.Raw))

	if len(cert.CRLDistributionPoints) > 0 {
		field(buf, "CRL Distribution Points", strings.Join(cert.CRLDistributionPoints, ", "))
	}
	if len(cert.OCSPServer) > 0 {
		field(buf, "OCSP Servers", strings.Join(cert.OCSPServer, ", "))
	}
	if len(cert.IssuingCertificateURL) > 0 {
		field(buf, "Issuing Certificate URLs", strings.Join(cert.IssuingCertificateURL, ", "))
	}

	field(buf, "Self-Signed", yesNo(isSelfSigned(cert)))
}

func renderPrivateKey(buf *bytes.Buffer, index int, key *PrivateKeyInfo) {
	fmt.Fprintf(buf, "\nPrivate Key [%d]\n", index)

	switch {
	case key.Key != nil:
		field(buf, "Type", keyTypeString(key.Kind, key.Bits, key.Curve))
	case key.Encrypted:
		field(buf, "Type", key.Kind)
		hint := "pass -password to decrypt"
		if key.Source == "ENCRYPTED PRIVATE KEY" {
			hint = "PKCS#8 password encryption is not supported"
		}
		field(buf, "Status", "encrypted ("+hint+")")
	default:
		field(buf, "Type", key.Kind)
		field(buf, "Status", "not parsed (unsupported key format)")
	}

	field(buf, "Source", key.Source)
	if key.CertIndex > 0 {
		field(buf, "Matches Certificate", fmt.Sprintf("[%d]", key.CertIndex))
	} else if key.Key != nil {
		field(buf, "Matches Certificate", "(none)")
	}
}

func renderPublicKey(buf *bytes.Buffer, index int, key *PublicKeyInfo) {
	fmt.Fprintf(buf, "\nPublic Key [%d]\n", index)
	field(buf, "Type", keyTypeString(key.Kind, key.Bits, key.Curve))
	field(buf, "Source", key.Source)
}

func renderCSR(buf *bytes.Buffer, index int, csr *x509.CertificateRequest) {
	fmt.Fprintf(buf, "\nCertificate Request [%d]\n", index)
	field(buf, "Subject", csr.Subject.String())
	field(buf, "Signature Algorithm", csr.SignatureAlgorithm.String())

	kind, bits, curve := describeKey(csr.PublicKey)
	field(buf, "Public Key", keyTypeString(kind, bits, curve))

	if sans := subjectAltNamesForCSR(csr); len(sans) > 0 {
		field(buf, "Subject Alt Names", strings.Join(sans, ", "))
	} else {
		field(buf, "Subject Alt Names", "(none)")
	}
	if err := csr.CheckSignature(); err != nil {
		field(buf, "Signature Valid", "no ("+err.Error()+")")
	} else {
		field(buf, "Signature Valid", "yes")
	}
}

func renderCRL(buf *bytes.Buffer, index int, crl *x509.RevocationList) {
	fmt.Fprintf(buf, "\nCertificate Revocation List [%d]\n", index)
	field(buf, "Issuer", crl.Issuer.String())
	field(buf, "This Update", formatTime(crl.ThisUpdate))
	if crl.NextUpdate.IsZero() {
		field(buf, "Next Update", "(none)")
	} else {
		field(buf, "Next Update", formatTime(crl.NextUpdate))
	}
	field(buf, "Signature Algorithm", crl.SignatureAlgorithm.String())
	field(buf, "Revoked Certificates", fmt.Sprintf("%d", len(crl.RevokedCertificateEntries)))
}

func field(w *bytes.Buffer, label, value string) {
	fmt.Fprintf(w, "  %-26s %s\n", label+":", value)
}

func formatTime(t time.Time) string {
	return t.UTC().Format("2006-01-02 15:04:05 MST")
}

func validityDescription(cert *x509.Certificate, now time.Time) string {
	switch {
	case now.Before(cert.NotBefore):
		return "not valid yet (" + humanDuration(cert.NotBefore.Sub(now)) + " left)"
	case now.After(cert.NotAfter):
		return "EXPIRED (" + humanDuration(now.Sub(cert.NotAfter)) + " ago)"
	default:
		return "valid (" + humanDuration(cert.NotAfter.Sub(now)) + " left)"
	}
}

func humanDuration(d time.Duration) string {
	if d < 0 {
		d = -d
	}
	days := int(d / (24 * time.Hour))
	if days > 0 {
		if days == 1 {
			return "1 day"
		}
		return fmt.Sprintf("%d days", days)
	}
	hours := int(d / time.Hour)
	if hours > 0 {
		if hours == 1 {
			return "1 hour"
		}
		return fmt.Sprintf("%d hours", hours)
	}
	minutes := int(d / time.Minute)
	if minutes > 0 {
		if minutes == 1 {
			return "1 minute"
		}
		return fmt.Sprintf("%d minutes", minutes)
	}
	seconds := int(d / time.Second)
	if seconds == 1 {
		return "1 second"
	}
	return fmt.Sprintf("%d seconds", seconds)
}

func keyTypeString(kind string, bits int, curve string) string {
	parts := []string{kind}
	if curve != "" && curve != kind {
		parts = append(parts, curve)
	}
	if bits > 0 {
		parts = append(parts, fmt.Sprintf("%d bits", bits))
	}
	return strings.Join(parts, " ")
}

func subjectAltNames(cert *x509.Certificate) []string {
	var names []string
	for _, name := range cert.DNSNames {
		names = append(names, "DNS:"+name)
	}
	for _, ip := range cert.IPAddresses {
		names = append(names, "IP:"+ip.String())
	}
	for _, email := range cert.EmailAddresses {
		names = append(names, "email:"+email)
	}
	for _, uri := range cert.URIs {
		names = append(names, "URI:"+uri.String())
	}
	return names
}

func subjectAltNamesForCSR(csr *x509.CertificateRequest) []string {
	var names []string
	for _, name := range csr.DNSNames {
		names = append(names, "DNS:"+name)
	}
	for _, ip := range csr.IPAddresses {
		names = append(names, "IP:"+ip.String())
	}
	for _, email := range csr.EmailAddresses {
		names = append(names, "email:"+email)
	}
	for _, uri := range csr.URIs {
		names = append(names, "URI:"+uri.String())
	}
	return names
}

func keyUsageNames(usage x509.KeyUsage) []string {
	var names []string
	flags := []struct {
		bit  x509.KeyUsage
		name string
	}{
		{x509.KeyUsageDigitalSignature, "Digital Signature"},
		{x509.KeyUsageContentCommitment, "Content Commitment"},
		{x509.KeyUsageKeyEncipherment, "Key Encipherment"},
		{x509.KeyUsageDataEncipherment, "Data Encipherment"},
		{x509.KeyUsageKeyAgreement, "Key Agreement"},
		{x509.KeyUsageCertSign, "Certificate Sign"},
		{x509.KeyUsageCRLSign, "CRL Sign"},
		{x509.KeyUsageEncipherOnly, "Encipher Only"},
		{x509.KeyUsageDecipherOnly, "Decipher Only"},
	}
	for _, flag := range flags {
		if usage&flag.bit != 0 {
			names = append(names, flag.name)
		}
	}
	return names
}

func extendedKeyUsageNames(cert *x509.Certificate) []string {
	var names []string
	for _, usage := range cert.ExtKeyUsage {
		names = append(names, extKeyUsageName(usage))
	}
	for _, oid := range cert.UnknownExtKeyUsage {
		names = append(names, "OID "+oid.String())
	}
	return names
}

func extKeyUsageName(usage x509.ExtKeyUsage) string {
	switch usage {
	case x509.ExtKeyUsageAny:
		return "Any"
	case x509.ExtKeyUsageServerAuth:
		return "TLS Web Server Authentication"
	case x509.ExtKeyUsageClientAuth:
		return "TLS Web Client Authentication"
	case x509.ExtKeyUsageCodeSigning:
		return "Code Signing"
	case x509.ExtKeyUsageEmailProtection:
		return "E-mail Protection"
	case x509.ExtKeyUsageIPSECEndSystem:
		return "IPSec End System"
	case x509.ExtKeyUsageIPSECTunnel:
		return "IPSec Tunnel"
	case x509.ExtKeyUsageIPSECUser:
		return "IPSec User"
	case x509.ExtKeyUsageTimeStamping:
		return "Time Stamping"
	case x509.ExtKeyUsageOCSPSigning:
		return "OCSP Signing"
	case x509.ExtKeyUsageMicrosoftServerGatedCrypto:
		return "Microsoft Server Gated Crypto"
	case x509.ExtKeyUsageNetscapeServerGatedCrypto:
		return "Netscape Server Gated Crypto"
	case x509.ExtKeyUsageMicrosoftCommercialCodeSigning:
		return "Microsoft Commercial Code Signing"
	case x509.ExtKeyUsageMicrosoftKernelCodeSigning:
		return "Microsoft Kernel Code Signing"
	default:
		return fmt.Sprintf("Unknown (%d)", usage)
	}
}

func basicConstraintsDescription(cert *x509.Certificate) string {
	if !cert.BasicConstraintsValid {
		return "(not present)"
	}
	if !cert.IsCA {
		return "CA:FALSE"
	}
	switch {
	case cert.MaxPathLenZero:
		return "CA:TRUE, pathlen:0"
	case cert.MaxPathLen > 0:
		return fmt.Sprintf("CA:TRUE, pathlen:%d", cert.MaxPathLen)
	default:
		return "CA:TRUE"
	}
}

func isSelfSigned(cert *x509.Certificate) bool {
	if !bytes.Equal(cert.RawSubject, cert.RawIssuer) {
		return false
	}
	return cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) == nil
}

func colonHex(data []byte) string {
	if len(data) == 0 {
		return "(none)"
	}
	var b strings.Builder
	b.Grow(len(data)*3 - 1)
	for i, value := range data {
		if i > 0 {
			b.WriteByte(':')
		}
		fmt.Fprintf(&b, "%02X", value)
	}
	return b.String()
}

func fingerprint(h hash.Hash, data []byte) string {
	h.Write(data)
	return colonHex(h.Sum(nil))
}

func yesNo(value bool) string {
	if value {
		return "yes"
	}
	return "no"
}

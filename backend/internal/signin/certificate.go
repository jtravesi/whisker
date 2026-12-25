package signin

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

const (
	maxChain   = 10
	maxRSABits = 8192
)

// OpenedCertificate is a client certificate with its key, read from the file
// that a person uploads.
type OpenedCertificate struct {
	// PEM has the certificate, the others of its chain, and the key.
	PEM             Secret
	Subject, Issuer string
	NotAfter        time.Time
	// Problem says why the file is of no use, and Field which one it is
	// about; the rest is empty then.
	Problem Reason
	Field   Field
}

// certificateError is why a file is refused.
type certificateError struct {
	field  Field
	reason Reason
}

func (e *certificateError) Error() string { return "certificate refused: " + string(e.reason) }

func refuse(r Reason) error { return &certificateError{FieldCertificate, r} }

// openCertificate reads a PKCS#12 or PEM file. A crafted PKCS#12 one can ask
// for hours of work, so only OpenInProcess calls it.
func openCertificate(file []byte, password string) (OpenedCertificate, error) {
	key, certs, err := readCertificate(file, password)
	if err != nil {
		return OpenedCertificate{}, err
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return OpenedCertificate{}, refuse(ReasonInvalid)
	}
	if r, ok := key.(*rsa.PrivateKey); ok && r.N.BitLen() > maxRSABits {
		return OpenedCertificate{}, refuse(ReasonInvalid)
	}
	public, ok := signer.Public().(interface{ Equal(x crypto.PublicKey) bool })
	if !ok || len(certs) > maxChain {
		return OpenedCertificate{}, refuse(ReasonInvalid)
	}
	// The one of the key is not always the first.
	leaf := -1
	for i, c := range certs {
		if public.Equal(c.PublicKey) {
			leaf = i
			break
		}
	}
	if leaf < 0 {
		return OpenedCertificate{}, refuse(ReasonNoPrivateKey)
	}
	c := certs[leaf]
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return OpenedCertificate{}, refuse(ReasonInvalid)
	}
	var out bytes.Buffer
	_ = pem.Encode(&out, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	for i, other := range certs {
		if i != leaf {
			_ = pem.Encode(&out, &pem.Block{Type: "CERTIFICATE", Bytes: other.Raw})
		}
	}
	_ = pem.Encode(&out, &pem.Block{Type: "PRIVATE KEY", Bytes: der})
	return OpenedCertificate{
		PEM: Secret(out.String()), Subject: display(c.Subject.String(), maxText), Issuer: display(c.Issuer.String(), maxText), NotAfter: c.NotAfter.UTC(),
	}, nil
}

func readCertificate(file []byte, password string) (any, []*x509.Certificate, error) {
	if bytes.Contains(file, []byte("-----BEGIN ")) {
		return readPEM(file)
	}
	key, first, others, err := pkcs12.DecodeChain(file, password)
	switch {
	case err == nil:
		return key, append([]*x509.Certificate{first}, others...), nil
	case errors.Is(err, pkcs12.ErrIncorrectPassword), errors.Is(err, pkcs12.ErrDecryption):
		return nil, nil, &certificateError{FieldCertificatePassword, ReasonWrongPassword}
	// The library has no value for this one.
	case strings.HasSuffix(err.Error(), "private key missing"):
		return nil, nil, refuse(ReasonNoPrivateKey)
	default:
		return nil, nil, refuse(ReasonInvalid)
	}
}

func readPEM(file []byte) (key any, certs []*x509.Certificate, err error) {
	for block, rest := pem.Decode(file); block != nil; block, rest = pem.Decode(rest) {
		var k any
		switch block.Type {
		case "CERTIFICATE":
			c, err := x509.ParseCertificate(block.Bytes)
			if err != nil || len(certs) >= maxChain {
				return nil, nil, refuse(ReasonInvalid)
			}
			certs = append(certs, c)
			continue
		case "ENCRYPTED PRIVATE KEY":
			return nil, nil, refuse(ReasonKeyEncrypted)
		case "PRIVATE KEY":
			k, err = x509.ParsePKCS8PrivateKey(block.Bytes)
		case "RSA PRIVATE KEY":
			if block.Headers["DEK-Info"] != "" {
				return nil, nil, refuse(ReasonKeyEncrypted)
			}
			k, err = x509.ParsePKCS1PrivateKey(block.Bytes)
		case "EC PRIVATE KEY":
			if block.Headers["DEK-Info"] != "" {
				return nil, nil, refuse(ReasonKeyEncrypted)
			}
			k, err = x509.ParseECPrivateKey(block.Bytes)
		default:
			continue // such as EC PARAMETERS
		}
		if err != nil || key != nil {
			return nil, nil, refuse(ReasonInvalid)
		}
		key = k
	}
	if len(certs) == 0 {
		return nil, nil, refuse(ReasonInvalid)
	}
	if key == nil {
		return nil, nil, refuse(ReasonNoPrivateKey)
	}
	return key, certs, nil
}

// display returns a text that comes from a file as it can be shown: without
// control or invisible characters, and not too long.
func display(s string, limit int) string {
	s = strings.Map(func(r rune) rune {
		if r == utf8.RuneError || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
	if r := []rune(s); len(r) > limit {
		s = string(r[:limit-1]) + "…"
	}
	return s
}

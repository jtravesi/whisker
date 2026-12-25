package signin

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

// TestMain lets the test program be the process that opens certificates.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "open-certificate" {
		if len(os.Environ()) != 2 {
			os.Exit(3) // it got more than its own two settings
		}
		if err := ServeOpen(os.Stdin, os.Stdout); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

type issued struct {
	key      crypto.Signer
	cert, ca *x509.Certificate
}

func issue(t *testing.T, key crypto.Signer, name string, notAfter time.Time) issued {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(subject string, public crypto.PublicKey, parent *x509.Certificate) *x509.Certificate {
		c := &x509.Certificate{
			SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: subject}, NotBefore: notAfter.Add(-time.Hour), NotAfter: notAfter,
			IsCA: parent == nil, BasicConstraintsValid: true,
		}
		if parent == nil {
			parent = c
		}
		der, err := x509.CreateCertificate(rand.Reader, c, parent, public, caKey)
		if err != nil {
			t.Fatal(err)
		}
		out, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	ca := sign("Example Test CA", caKey.Public(), nil)
	return issued{key: key, ca: ca, cert: sign(name, key.Public(), ca)}
}

func ecKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func block(kind string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der})
}

func TestOpenCertificate(t *testing.T) {
	later := time.Date(2040, 3, 12, 0, 0, 0, 0, time.UTC)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	a, r := issue(t, ecKey(t), "test-customer-01", later), issue(t, rsaKey, "rsa\u202e\x07 user", time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC))
	p12 := func(e *pkcs12.Encoder, i issued, password string) []byte {
		b, err := e.Encode(i.key, i.cert, []*x509.Certificate{i.ca}, password)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(a.key)
	if err != nil {
		t.Fatal(err)
	}
	ec, err := x509.MarshalECPrivateKey(a.key.(*ecdsa.PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	trust, err := pkcs12.Modern.EncodeTrustStore([]*x509.Certificate{a.cert}, "pw")
	if err != nil {
		t.Fatal(err)
	}
	cert, ca, key := block("CERTIFICATE", a.cert.Raw), block("CERTIFICATE", a.ca.Raw), block("PRIVATE KEY", pkcs8)
	join := func(b ...[]byte) []byte { return bytes.Join(b, nil) }
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	opener := NewOpener(exe, "open-certificate")
	t.Setenv("SECRETS_ENCRYPTION_KEY", "must not reach the process")

	for name, tt := range map[string]struct {
		file     []byte
		password Secret
		problem  Reason
		field    Field
		subject  string
	}{
		"modern p12":           {file: p12(pkcs12.Modern, a, "pw"), password: "pw", subject: "CN=test-customer-01"},
		"old p12":              {file: p12(pkcs12.LegacyDES, a, "pw"), password: "pw", subject: "CN=test-customer-01"},
		"p12 without password": {file: p12(pkcs12.Modern, a, ""), subject: "CN=test-customer-01"},
		"expired RSA":          {file: p12(pkcs12.LegacyRC2, r, "pw"), password: "pw", subject: "CN=rsa user"},
		"PEM":                  {file: join(cert, ca, key), subject: "CN=test-customer-01"},
		"PEM, key first":       {file: join(block("EC PRIVATE KEY", ec), ca, cert), subject: "CN=test-customer-01"},
		"wrong password":       {file: p12(pkcs12.Modern, a, "pw"), password: "no", problem: ReasonWrongPassword, field: FieldCertificatePassword},
		"no password":          {file: p12(pkcs12.Modern, a, "pw"), problem: ReasonWrongPassword, field: FieldCertificatePassword},
		"p12 without key":      {file: trust, password: "pw", problem: ReasonNoPrivateKey, field: FieldCertificate},
		"PEM without key":      {file: join(cert, ca), problem: ReasonNoPrivateKey, field: FieldCertificate},
		"another's key":        {file: join(ca, key), problem: ReasonNoPrivateKey, field: FieldCertificate},
		"encrypted key":        {file: join(cert, block("ENCRYPTED PRIVATE KEY", pkcs8)), problem: ReasonKeyEncrypted, field: FieldCertificate},
		"old encrypted key": {file: join(cert, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Headers: map[string]string{"DEK-Info": "x"}, Bytes: ec})),
			problem: ReasonKeyEncrypted, field: FieldCertificate},
		"two keys":          {file: join(cert, key, key), problem: ReasonInvalid, field: FieldCertificate},
		"not a certificate": {file: []byte("hello"), problem: ReasonInvalid, field: FieldCertificate},
		"empty":             {problem: ReasonOutOfRange, field: FieldCertificate},
		"too big":           {file: make([]byte, MaxCertificateFile+1), problem: ReasonOutOfRange, field: FieldCertificate},
	} {
		c, err := opener.Open(context.Background(), tt.file, tt.password)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if c.Problem != tt.problem || c.Field != tt.field || c.Subject != tt.subject {
			t.Errorf("%s: %+v", name, c)
			continue
		}
		if tt.problem != "" {
			continue
		}
		// What is stored opens again, with the certificate of the key first.
		k, certs, err := readPEM([]byte(c.PEM.Reveal()))
		if err != nil || k == nil || len(certs) != 2 || certs[0].Subject.CommonName == "Example Test CA" || !certs[0].NotAfter.Equal(c.NotAfter) || c.Issuer != "CN=Example Test CA" {
			t.Errorf("%s: %v %d, %+v", name, err, len(certs), c)
		}
	}
}

// A file that asks for hours of work ends at the limit, and the next one can
// be opened.
func TestOpenCertificateStops(t *testing.T) {
	a := issue(t, ecKey(t), "a", time.Date(2040, 1, 1, 0, 0, 0, 0, time.UTC))
	good, err := pkcs12.Modern.Encode(a.key, a.cert, nil, "pw")
	if err != nil {
		t.Fatal(err)
	}
	slow := slowFile(t, good)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	o := NewOpener(exe, "open-certificate")
	o.timeout = 700 * time.Millisecond
	start := time.Now()
	c, err := o.Open(context.Background(), slow, "pw")
	if err != nil || c.Problem != ReasonInvalid || time.Since(start) < o.timeout || time.Since(start) > 5*time.Second {
		t.Fatalf("%+v, %v after %v", c, err, time.Since(start))
	}
	// Somebody waiting gives up when the first one takes too long.
	o.turn <- struct{}{}
	if _, err := o.Open(context.Background(), good, "pw"); !errors.Is(err, ErrBusy) {
		t.Errorf("err = %v, want busy", err)
	}
	<-o.turn
	o.timeout = openTimeout
	if c, err := o.Open(context.Background(), good, "pw"); err != nil || c.Subject != "CN=a" {
		t.Errorf("%+v, %v", c, err)
	}
	// Its errors have nothing of what it was given.
	if _, err := NewOpener(exe, "-test.run=^$").Open(context.Background(), good, "Password-1"); err == nil || strings.Contains(fmt.Sprint(err), "Password-1") {
		t.Errorf("err = %v", err)
	}
}

// slowFile changes the number of rounds of the file's MAC, its last field.
func slowFile(t *testing.T, p12 []byte) []byte {
	t.Helper()
	// Replaces the last INTEGER by a four-byte one, and makes the outer
	// sequences longer.
	i := bytes.LastIndex(p12, []byte{0x02, 0x02, 0x08, 0x00}) // 2048
	if i < 0 {
		t.Fatal("no rounds in the file")
	}
	out := append(bytes.Clone(p12[:i]), 0x02, 0x04, 0x7f, 0xff, 0xff, 0xff)
	out = append(out, p12[i+4:]...)
	binary.BigEndian.PutUint16(out[2:], binary.BigEndian.Uint16(out[2:])+2)
	// The sequence of the MAC is the last one that reaches the end.
	for j := i - 1; j > 4; j-- {
		if out[j] == 0x30 && int(out[j+1]) == len(p12)-j-2 && out[j+1] < 0x7e {
			out[j+1] += 2
			return out
		}
	}
	t.Fatal("no MAC in the file")
	return nil
}

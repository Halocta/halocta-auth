// Command offline-ca creates an offline root and signs Halocta Auth intermediate CSRs.
package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/term"
	"software.sslmate.com/src/go-pkcs12"
)

func password(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	b, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	defer clear(b)
	return string(b), err
}

func writeNew(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	closeErr := f.Close()
	if err = errors.Join(err, closeErr); err != nil {
		os.Remove(path)
	}
	return err
}

func caTemplate(now time.Time, days, pathLen int) *x509.Certificate {
	return &x509.Certificate{NotBefore: now, NotAfter: now.AddDate(0, 0, days), SignatureAlgorithm: x509.SHA384WithRSA, BasicConstraintsValid: true, IsCA: true, MaxPathLen: pathLen, MaxPathLenZero: pathLen == 0, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
}

func initialize(dir, name string) error {
	if strings.TrimSpace(name) == "" {
		return errors.New("Root CA name is required")
	}
	pass, err := password("New root password (at least 12 characters): ")
	if err != nil {
		return err
	}
	if len([]rune(pass)) < 12 {
		return errors.New("Use at least 12 characters")
	}
	confirm, err := password("Confirm root password: ")
	if err != nil {
		return err
	}
	if confirm != pass {
		return errors.New("Passwords do not match")
	}
	key, err := rsa.GenerateKey(rand.Reader, 4096)
	if err != nil {
		return err
	}
	root := caTemplate(time.Now().UTC().Add(-time.Minute), 3650, 1)
	root.Subject = pkix.Name{CommonName: name}
	der, err := x509.CreateCertificate(rand.Reader, root, root, &key.PublicKey, key)
	if err != nil {
		return err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	pfx, err := pkcs12.Modern.WithIterations(200000).Encode(key, cert, nil, pass)
	if err != nil {
		return err
	}
	if err = os.Mkdir(dir, 0700); err != nil {
		return err
	}
	if err = writeNew(filepath.Join(dir, "root.pfx"), pfx); err != nil {
		return err
	}
	if err = writeNew(filepath.Join(dir, "root.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})); err != nil {
		return err
	}
	fmt.Printf("Root certificate: %s\nSHA-256: %X\nKeep root.pfx offline. Import only root.crt into Halocta Auth.\n", filepath.Join(dir, "root.crt"), sha256.Sum256(der))
	return nil
}

func sign(dir, input, output string) error {
	raw, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE REQUEST" || len(bytes.TrimSpace(rest)) != 0 {
		return errors.New("Expected a PEM certificate request")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return err
	}
	if err = csr.CheckSignature(); err != nil {
		return err
	}
	fmt.Printf("CSR subject: %s\nCSR SHA-256: %X\nCompare this fingerprint with Halocta Auth. Type SIGN to continue: ", csr.Subject, sha256.Sum256(csr.Raw))
	reply, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil {
		return err
	}
	if strings.TrimSpace(reply) != "SIGN" {
		return errors.New("Signature cancelled")
	}
	data, err := os.ReadFile(filepath.Join(dir, "root.pfx"))
	if err != nil {
		return err
	}
	pass, err := password("Root password: ")
	if err != nil {
		return err
	}
	private, root, _, err := pkcs12.DecodeChain(data, pass)
	if err != nil {
		return err
	}
	key, ok := private.(*rsa.PrivateKey)
	if !ok {
		return errors.New("Expected an RSA root")
	}
	pub, ok := root.PublicKey.(*rsa.PublicKey)
	if !ok || !pub.Equal(&key.PublicKey) || root.CheckSignatureFrom(root) != nil || !root.BasicConstraintsValid || !root.IsCA || root.KeyUsage&x509.KeyUsageCertSign == 0 || root.MaxPathLenZero {
		return errors.New("Invalid issuing root")
	}
	now := time.Now().UTC().Truncate(time.Second)
	cert := caTemplate(now, 730, 0)
	if now.Before(root.NotBefore) || cert.NotAfter.After(root.NotAfter) {
		return errors.New("Root validity does not cover this intermediate")
	}
	cert.RawSubject = csr.RawSubject
	der, err := x509.CreateCertificate(rand.Reader, cert, root, csr.PublicKey, key)
	if err != nil {
		return err
	}
	if err = writeNew(output, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})); err != nil {
		return err
	}
	fmt.Println("Import the signed intermediate into Halocta Auth:", output)
	return nil
}

func run(args []string) error {
	if len(args) == 3 && args[0] == "init" {
		return initialize(args[1], args[2])
	}
	if len(args) == 4 && args[0] == "sign" {
		return sign(args[1], args[2], args[3])
	}
	return errors.New("Usage: halocta-offline-ca.exe init root-ca \"Halocta Auth Root CA\"\n       halocta-offline-ca.exe sign root-ca intermediate.csr intermediate.crt")
}
func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

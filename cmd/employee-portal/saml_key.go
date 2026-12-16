package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

// The certificate and its key are published together and survive portal restarts.
func samlCredential(dir string) (*rsa.PrivateKey, *x509.Certificate, error) {
	path := filepath.Join(dir, "sso-saml.pem")
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		key, err := rsa.GenerateKey(rand.Reader, 3072)
		if err != nil {
			return nil, nil, err
		}
		serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
		if err != nil {
			return nil, nil, err
		}
		now := time.Now()
		tpl := x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "Halocta Auth SAML"}, NotBefore: now.Add(-5 * time.Minute), NotAfter: now.AddDate(5, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment}
		der, err := x509.CreateCertificate(rand.Reader, &tpl, &tpl, &key.PublicKey, key)
		if err != nil {
			return nil, nil, err
		}
		f, err := os.CreateTemp(dir, ".saml-*")
		if err != nil {
			return nil, nil, err
		}
		defer os.Remove(f.Name())
		err = pem.Encode(f, &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
		if err == nil {
			err = pem.Encode(f, &pem.Block{Type: "CERTIFICATE", Bytes: der})
		}
		if err == nil {
			err = f.Sync()
		}
		closeErr := f.Close()
		if err != nil {
			return nil, nil, err
		}
		if closeErr != nil {
			return nil, nil, closeErr
		}
		if err = os.Link(f.Name(), path); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, nil, err
		}
	}
	pair, err := tls.LoadX509KeyPair(path, path)
	if err != nil {
		return nil, nil, err
	}
	key, ok := pair.PrivateKey.(*rsa.PrivateKey)
	if !ok || key.N.BitLen() < 2048 {
		return nil, nil, errors.New("invalid SAML signing key")
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	return key, cert, err
}

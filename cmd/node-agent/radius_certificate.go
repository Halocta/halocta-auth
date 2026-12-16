package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"halocta/internal/freeradius"
)

func (a *agent) radiusKey() (*rsa.PrivateKey, error) {
	path := filepath.Join(a.radiusDir, "certs", freeradius.ServerKey)
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return nil, err
		}
		data = pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
		return key, a.writeRadiusFile(path, data, radiusFileMode)
	}
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "RSA PRIVATE KEY" {
		return nil, errors.New("expected an RSA private key in certs/server.key")
	}
	return x509.ParsePKCS1PrivateKey(block.Bytes)
}

func (a *agent) ensureRadiusCert() error {
	key, err := a.radiusKey()
	if err != nil {
		return fmt.Errorf("EAP private key: %w", err)
	}
	dir := filepath.Join(a.radiusDir, "certs")
	name := a.nodeID()
	now := a.now()
	active := readRadiusBundle(filepath.Join(dir, "active"))
	if _, _, err := verifyRadiusBundle(active, &key.PublicKey, name, now, nil); err == nil {
		return nil
	}
	// Keep any valid files deployed in the previous layout during upgrade.
	legacy := readRadiusBundle(dir)
	if _, _, err := verifyRadiusBundle(legacy, &key.PublicKey, name, now, nil); err == nil {
		return a.installRadiusBundle(legacy, false)
	}
	cert, err := standInCertificate(name, key, now)
	if err != nil {
		return err
	}
	a.log.Warn("using a temporary EAP certificate until the management node issues one")
	return a.installRadiusBundle(freeradius.CertificateBundle{ServerPEM: cert, CAPEM: cert}, false)
}

func readRadiusBundle(dir string) freeradius.CertificateBundle {
	leaf, _ := os.ReadFile(filepath.Join(dir, freeradius.ServerCert))
	ca, _ := os.ReadFile(filepath.Join(dir, freeradius.CACert))
	return freeradius.CertificateBundle{ServerPEM: string(leaf), CAPEM: string(ca)}
}

func verifyRadiusBundle(bundle freeradius.CertificateBundle, key *rsa.PublicKey, name string, now time.Time, config *freeradius.CertificateConfig) (*x509.Certificate, *x509.Certificate, error) {
	leaf, err := freeradius.ParseCertificate([]byte(bundle.ServerPEM))
	if err != nil {
		return nil, nil, err
	}
	ca, err := freeradius.ParseCertificate([]byte(bundle.CAPEM))
	if err != nil {
		return nil, nil, err
	}
	if !key.Equal(leaf.PublicKey) || leaf.IsCA || leaf.Subject.CommonName != name ||
		!slices.Equal(leaf.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}) ||
		now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return nil, nil, errors.New("certificate key, identity, usage or validity is incorrect")
	}
	if config != nil && (freeradius.CertificateFingerprint(ca) != config.CAFingerprint ||
		!slices.Equal(leaf.DNSNames, config.DNSNames) || !ca.IsCA || leaf.Equal(ca)) {
		return nil, nil, errors.New("certificate CA or DNS names differ from the heartbeat")
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now}); err != nil {
		return nil, nil, fmt.Errorf("certificate verification: %w", err)
	}
	return leaf, ca, nil
}

func standInCertificate(name string, key *rsa.PrivateKey, now time.Time) (string, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return "", err
	}
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(0, 0, 30),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), nil
}

func (a *agent) reconcileRadiusCertificate(ctx context.Context, config freeradius.CertificateConfig) {
	err := a.refreshRadiusCertificate(ctx, config)
	message := ""
	if err != nil {
		message = "RADIUS 802.1X certificate: " + err.Error()
	}
	a.mu.Lock()
	old := a.radiusCertIssue
	a.radiusCertIssue = message
	a.mu.Unlock()
	if message != "" && old != message {
		a.log.Warn(message)
	}
}

func (a *agent) refreshRadiusCertificate(ctx context.Context, config freeradius.CertificateConfig) error {
	key, err := a.radiusKey()
	if err != nil {
		return err
	}
	name := a.nodeID()
	current := readRadiusBundle(filepath.Join(a.radiusDir, "certs", "active"))
	leaf, _, err := verifyRadiusBundle(current, &key.PublicKey, name, a.now(), &config)
	if err == nil && !freeradius.CertificateNeedsRenewal(leaf, a.now()) {
		return nil
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: name},
	}, key)
	if err != nil {
		return err
	}
	body, _ := json.Marshal(map[string]string{
		"csr_pem": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr})),
	})
	raw, err := a.post(ctx, a.client, "/v1/node/certificate", "", body)
	if err != nil {
		return err
	}
	var bundle freeradius.CertificateBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		return err
	}
	leaf, _, err = verifyRadiusBundle(bundle, &key.PublicKey, name, a.now(), &config)
	if err != nil {
		return err
	}
	a.radiusMu.Lock()
	defer a.radiusMu.Unlock()
	if err := a.installRadiusBundle(bundle, true); err != nil {
		return err
	}
	a.log.Info("installed RADIUS 802.1X server certificate", "expires", leaf.NotAfter, "names", leaf.DNSNames)
	if a.supervising {
		a.restartRadius()
	} else {
		a.log.Warn("restart FreeRADIUS to use the RADIUS 802.1X server certificate")
	}
	return nil
}

func (a *agent) installRadiusBundle(bundle freeradius.CertificateBundle, check bool) error {
	dir := filepath.Join(a.radiusDir, "certs")
	link := filepath.Join(dir, "active")
	previous, err := os.Readlink(link)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	stage, err := os.MkdirTemp(dir, "bundle-")
	if err != nil {
		return err
	}
	active := false
	defer func() {
		if !active {
			_ = os.RemoveAll(stage)
		}
	}()
	for name, data := range map[string]string{
		freeradius.ServerCert: bundle.ServerPEM, freeradius.CACert: bundle.CAPEM,
	} {
		if err := a.writeRadiusFile(filepath.Join(stage, name), []byte(data), radiusFileMode); err != nil {
			return err
		}
	}
	if err := os.Symlink("../"+freeradius.ServerKey, filepath.Join(stage, freeradius.ServerKey)); err != nil {
		return err
	}
	next := filepath.Join(stage, ".active")
	switchTo := func(target string) error {
		if target == "" {
			return os.Remove(link)
		}
		if err := os.Symlink(target, next); err != nil {
			return err
		}
		return os.Rename(next, link)
	}
	if err := syncDir(stage); err != nil {
		return err
	}
	if err := switchTo(filepath.Base(stage)); err != nil {
		return err
	}
	active = true
	err = syncDir(dir)
	if err == nil && check {
		err = a.checkRadius()
	}
	if err != nil {
		if rollback := switchTo(previous); rollback != nil {
			return errors.Join(err, fmt.Errorf("restore previous EAP certificate: %w", rollback))
		}
		active = false
		return errors.Join(err, syncDir(dir))
	}
	if strings.HasPrefix(previous, "bundle-") && filepath.Base(previous) == previous {
		_ = os.RemoveAll(filepath.Join(dir, previous))
	}
	return nil
}

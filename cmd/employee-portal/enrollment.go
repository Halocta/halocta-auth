package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"math/big"
	"net/http"
	"text/template"
	"time"

	"github.com/google/uuid"
	"github.com/smallstep/pkcs7"
	"github.com/smallstep/scep"
	bolt "go.etcd.io/bbolt"
	"software.sslmate.com/src/go-pkcs12"
)

type challenge struct {
	Owner  person
	Until  time.Time
	Device deviceRequest
}

func (p *portal) client(user string, k *rsa.PublicKey) (*x509.Certificate, error) {
	now := time.Now()
	expiry := now.Add(7 * 24 * time.Hour)
	if expiry.After(p.ca.NotAfter) {
		expiry = p.ca.NotAfter
	}
	if !expiry.After(now) || now.Before(p.ca.NotBefore) {
		return nil, errEnrollment
	}
	serial, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if e != nil {
		return nil, e
	}
	t := x509.Certificate{CRLDistributionPoints: []string{p.origin + base + "issuer.crl"}, SerialNumber: serial, Subject: pkix.Name{CommonName: user}, NotBefore: now.Add(-time.Minute), NotAfter: expiry, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, BasicConstraintsValid: true}
	der, e := x509.CreateCertificate(rand.Reader, &t, p.ca, k, p.key)
	if e != nil {
		return nil, e
	}
	return x509.ParseCertificate(der)
}

//go:embed profiles/*
var profiles embed.FS
var templates = template.Must(template.New("").Funcs(template.FuncMap{"esc": html.EscapeString}).ParseFS(profiles, "profiles/*"))

type profileData struct{ SSID, Server, User, Anchor, URL, Ticket, PayloadID, WifiID, IdentityID, AnchorID, Bundle, Password string }

func (p *portal) profile(a person) profileData {
	return profileData{SSID: p.ssid, Server: p.server, User: a.User, Anchor: base64.StdEncoding.EncodeToString(p.anchor.Raw), URL: p.origin + base + "scep", PayloadID: uuid.NewString(), WifiID: uuid.NewString(), IdentityID: uuid.NewString(), AnchorID: uuid.NewString()}
}
func render(name string, d profileData) ([]byte, error) {
	var b bytes.Buffer
	e := templates.ExecuteTemplate(&b, name, d)
	return b.Bytes(), e
}
func (p *portal) apple(a person, device deviceRequest) ([]byte, error) {
	d := p.profile(a)
	d.Ticket = token()
	raw, e := render("apple.xml", d)
	if e != nil {
		return nil, e
	}
	cms, e := pkcs7.NewSignedData(raw)
	if e != nil {
		return nil, e
	}
	cms.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA256)
	if e = cms.AddSignerChain(p.signer, p.signKey, []*x509.Certificate{p.ca}, pkcs7.SignerInfoConfig{}); e != nil {
		return nil, e
	}
	out, e := cms.Finish()
	if e != nil {
		return nil, e
	}
	k := sha256.Sum256([]byte(d.Ticket))
	now := time.Now()
	val, e := json.Marshal(challenge{Owner: a, Until: now.Add(10 * time.Minute), Device: device})
	if e != nil {
		return nil, e
	}
	e = p.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("challenges"))
		c := b.Cursor()
		for key, v := c.First(); key != nil; key, v = c.Next() {
			var old challenge
			if json.Unmarshal(v, &old) != nil || !old.Until.After(now) {
				if e := c.Delete(); e != nil {
					return e
				}
			}
		}
		return b.Put(k[:], val)
	})
	return out, e
}
func (p *portal) android(a person, device deviceRequest) ([]byte, error) {
	k, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		return nil, e
	}
	c, e := p.client(a.User, &k.PublicKey)
	if e != nil {
		return nil, e
	}
	d := p.profile(a)
	d.Password = token()
	bundle, e := pkcs12.LegacyDES.Encode(k, c, []*x509.Certificate{p.ca}, d.Password)
	if e != nil {
		return nil, e
	}
	d.Bundle = base64.StdEncoding.EncodeToString(bundle)
	out, e := render("android.xml", d)
	if e != nil {
		return nil, e
	}
	e = p.db.Update(func(tx *bolt.Tx) error { return recordIssued(tx, a, device, "android", c) })
	return out, e
}
func (p *portal) scep(w http.ResponseWriter, r *http.Request) {
	op := r.URL.Query().Get("operation")
	switch op {
	case "GetCACaps":
		fmt.Fprint(w, "SHA-256\nAES\nPOSTPKIOperation\nSCEPStandard\n")
		return
	case "GetCACert":
		w.Header().Set("Content-Type", "application/x-x509-ca-cert")
		w.Write(p.ca.Raw)
		return
	case "PKIOperation":
	default:
		http.Error(w, "unknown operation", 400)
		return
	}
	if r.Method != "POST" {
		http.Error(w, "POST required", 405)
		return
	}
	select {
	case p.slots <- struct{}{}:
		defer func() { <-p.slots }()
	default:
		http.Error(w, "busy", 429)
		return
	}
	data, e := io.ReadAll(r.Body)
	if e != nil {
		http.Error(w, "invalid body", 400)
		return
	}
	req, e := scep.ParsePKIMessage(data)
	if e != nil {
		http.Error(w, "invalid SCEP request", 400)
		return
	}
	var reply *scep.PKIMessage
	if req.MessageType == scep.PKCSReq && req.DecryptPKIEnvelope(p.ca, p.key) == nil && req.CSRReqMessage != nil && req.CSR != nil && req.CSR.CheckSignature() == nil {
		k, ok := req.CSR.PublicKey.(*rsa.PublicKey)
		if ok && k.N.BitLen() >= 2048 && k.N.BitLen() <= 4096 && len(req.ChallengePassword) == 43 {
			h := sha256.Sum256([]byte(req.ChallengePassword))
			var stored challenge
			e = p.db.View(func(tx *bolt.Tx) error { return json.Unmarshal(tx.Bucket([]byte("challenges")).Get(h[:]), &stored) })
			if e == nil && stored.Until.After(time.Now()) && stored.Owner.User == req.CSR.Subject.CommonName && p.active(r.Context(), stored.Owner) {
				e = p.db.Update(func(tx *bolt.Tx) error {
					b := tx.Bucket([]byte("challenges"))
					if b.Get(h[:]) == nil || !stored.Until.After(time.Now()) {
						return errEnrollment
					}
					crt, e := p.client(stored.Owner.User, k)
					if e != nil {
						return e
					}
					reply, e = req.Success(p.ca, p.key, crt)
					if e != nil {
						return e
					}
					if e := recordIssued(tx, stored.Owner, stored.Device, "apple", crt); e != nil {
						return e
					}
					return b.Delete(h[:])
				})
				if e != nil {
					reply = nil
				}
			}
		}
	}
	if reply == nil {
		reply, e = req.Fail(p.ca, p.key, scep.BadRequest)
		if e != nil {
			http.Error(w, "invalid enrollment", 400)
			return
		}
	}
	w.Header().Set("Content-Type", "application/x-pki-message")
	w.Write(reply.Raw)
}

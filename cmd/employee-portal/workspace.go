package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	bolt "go.etcd.io/bbolt"
)

type certEntry struct {
	Serial  string
	Expires time.Time
}
type deviceRecord struct {
	ID           string      `json:"id"`
	Name         string      `json:"name"`
	Platform     string      `json:"platform"`
	Issued       time.Time   `json:"issued"`
	Expires      time.Time   `json:"expires"`
	Revoked      *time.Time  `json:"revoked,omitempty"`
	Certificates []certEntry `json:"certificates,omitempty"`
}
type activity struct {
	At     time.Time `json:"at"`
	Label  string    `json:"label"`
	Result string    `json:"result"`
	Site   string    `json:"site,omitempty"`
}
type inventory struct {
	Devices   []deviceRecord
	Events    []activity
	FirstSeen time.Time
}
type deviceRequest struct{ ID, Name string }

var errDevice = errors.New("device no longer available")

func ownerKey(a person) []byte {
	h := sha256.Sum256([]byte(a.Source + "\x00" + a.Principal))
	return h[:]
}
func loadInventory(tx *bolt.Tx, a person) (inventory, error) {
	var v inventory
	if b := tx.Bucket([]byte("workspace")); b != nil {
		if raw := b.Get(ownerKey(a)); raw != nil {
			err := json.Unmarshal(raw, &v)
			return v, err
		}
	}
	return v, nil
}
func saveInventory(tx *bolt.Tx, a person, v inventory) error {
	b, e := tx.CreateBucketIfNotExists([]byte("workspace"))
	if e != nil {
		return e
	}
	raw, e := json.Marshal(v)
	if e != nil {
		return e
	}
	return b.Put(ownerKey(a), raw)
}
func (v *inventory) addEvent(label, result string) {
	now := time.Now().UTC()
	if v.FirstSeen.IsZero() {
		v.FirstSeen = now
	}
	v.Events = append([]activity{{At: now, Label: label, Result: result}}, v.Events...)
	if len(v.Events) > 50 {
		v.Events = v.Events[:50]
	}
}
func (p *portal) record(ctx context.Context, a person, label, result string) error {
	if p.cluster != nil {
		_, e := p.cluster.pool.Exec(ctx, "INSERT INTO public.sso_runtime_audit(source,principal,username,action,result) VALUES($1,$2,$3,$4,$5)", a.Source, a.Principal, a.User, label, result)
		return e
	}
	return p.db.Update(func(tx *bolt.Tx) error {
		v, e := loadInventory(tx, a)
		if e != nil {
			return e
		}
		v.addEvent(label, result)
		return saveInventory(tx, a, v)
	})
}
func deviceIndex(v inventory, id string) int {
	return slices.IndexFunc(v.Devices, func(d deviceRecord) bool { return d.ID == id })
}
func cleanName(s string) (string, bool) {
	s = strings.TrimSpace(s)
	return s, s != "" && utf8.RuneCountInString(s) <= 60 && !strings.ContainsAny(s, "\x00\r\n")
}
func recordIssued(tx *bolt.Tx, a person, request deviceRequest, platform string, crt *x509.Certificate) error {
	v, e := loadInventory(tx, a)
	if e != nil {
		return e
	}
	serial := crt.SerialNumber.Text(16)
	idx := deviceIndex(v, request.ID)
	if request.ID != "" && (idx < 0 || v.Devices[idx].Revoked != nil || v.Devices[idx].Platform != platform) {
		return errDevice
	}
	if idx < 0 {
		label := request.Name
		if label == "" {
			label = map[string]string{"apple": "Apple 设备", "android": "Android 设备"}[platform]
		}
		idx = len(v.Devices)
		v.Devices = append(v.Devices, deviceRecord{ID: serial, Name: label, Platform: platform})
	}
	d := &v.Devices[idx]
	d.Issued = time.Now().UTC()
	d.Expires = crt.NotAfter.UTC()
	d.Certificates = slices.DeleteFunc(d.Certificates, func(c certEntry) bool { return !c.Expires.After(time.Now()) })
	d.Certificates = append(d.Certificates, certEntry{serial, crt.NotAfter.UTC()})
	v.addEvent("设备证书已签发 · "+d.Name, "success")
	return saveInventory(tx, a, v)
}
func (p *portal) requireOwner(w http.ResponseWriter, r *http.Request) (person, bool) {
	s, ok := p.who(r)
	if !ok || !p.active(r.Context(), s.person) {
		http.Error(w, "登录已过期，请重新登录", 401)
		return person{}, false
	}
	return s.person, true
}

type networkHistory interface {
	networkEvents(context.Context, person, time.Time) ([]activity, error)
}

func (d *adDirectory) networkEvents(ctx context.Context, a person, since time.Time) ([]activity, error) {
	if a.Source == "local" || since.IsZero() {
		return nil, nil
	}
	rows, e := d.pool.Query(ctx, "SELECT at,label,outcome,site FROM public.employee_portal_network_events($1,$2,$3)", a.Source, a.User, since)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	var out []activity
	for rows.Next() {
		var ev activity
		if e := rows.Scan(&ev.At, &ev.Label, &ev.Result, &ev.Site); e != nil {
			return nil, e
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}
func (p *portal) home(w http.ResponseWriter, r *http.Request) {
	a, ok := p.requireOwner(w, r)
	if !ok {
		return
	}
	var v inventory
	e := p.db.View(func(tx *bolt.Tx) error { var err error; v, err = loadInventory(tx, a); return err })
	if e != nil {
		http.Error(w, "无法读取个人记录", 503)
		return
	}
	for i := range v.Devices {
		v.Devices[i].Certificates = nil
	}
	slices.SortFunc(v.Devices, func(a, b deviceRecord) int { return b.Issued.Compare(a.Issued) })
	if p.cluster != nil {
		rows, err := p.cluster.pool.Query(r.Context(), "SELECT at,action,result,min(at) OVER () FROM public.sso_runtime_audit WHERE source=$1 AND principal=$2 ORDER BY at DESC,id DESC LIMIT 30", a.Source, a.Principal)
		if err != nil {
			http.Error(w, "无法读取登录记录", 503)
			return
		}
		for rows.Next() {
			var event activity
			var first time.Time
			if err = rows.Scan(&event.At, &event.Label, &event.Result, &first); err != nil {
				break
			}
			if v.FirstSeen.IsZero() || first.Before(v.FirstSeen) {
				v.FirstSeen = first
			}
			v.Events = append(v.Events, event)
		}
		rows.Close()
		if err != nil || rows.Err() != nil {
			http.Error(w, "无法读取登录记录", 503)
			return
		}
	}
	networkError := false
	reader := p.history
	if reader == nil {
		reader, _ = p.directory.(networkHistory)
	}
	if reader != nil {
		extra, e := reader.networkEvents(r.Context(), a, v.FirstSeen)
		if e != nil {
			networkError = true
			log.Print("network history unavailable")
		} else {
			v.Events = append(v.Events, extra...)
		}
	}
	slices.SortStableFunc(v.Events, func(a, b activity) int { return b.At.Compare(a.At) })
	if len(v.Events) > 30 {
		v.Events = v.Events[:30]
	}
	jout(w, map[string]any{"devices": v.Devices, "events": v.Events, "networkError": networkError, "source": a.Source})
}
func (p *portal) changeDevice(w http.ResponseWriter, r *http.Request) {
	a, ok := p.requireOwner(w, r)
	if !ok {
		return
	}
	var in struct{ Name string }
	op := r.PathValue("action")
	if op != "revoke" && op != "rename" {
		http.NotFound(w, r)
		return
	}
	if op == "rename" {
		if json.NewDecoder(r.Body).Decode(&in) != nil {
			http.Error(w, "设备名无效", 400)
			return
		}
		if in.Name, ok = cleanName(in.Name); !ok {
			http.Error(w, "设备名需为 1 至 60 个字符", 400)
			return
		}
	}
	e := p.db.Update(func(tx *bolt.Tx) error {
		v, e := loadInventory(tx, a)
		if e != nil {
			return e
		}
		i := deviceIndex(v, r.PathValue("id"))
		if i < 0 {
			return errDevice
		}
		d := &v.Devices[i]
		if op == "rename" {
			d.Name = in.Name
		} else if d.Revoked == nil {
			now := time.Now().UTC()
			d.Revoked = &now
			v.addEvent("设备证书已吊销 · "+d.Name, "revoked")
		}
		return saveInventory(tx, a, v)
	})
	if errors.Is(e, errDevice) {
		http.NotFound(w, r)
		return
	}
	if e != nil {
		http.Error(w, "保存失败", 503)
		return
	}
	w.WriteHeader(204)
}
func (p *portal) crl(w http.ResponseWriter, r *http.Request) {
	var entries []x509.RevocationListEntry
	now := time.Now().UTC()
	e := p.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("workspace"))
		if b == nil {
			return nil
		}
		return b.ForEach(func(_, raw []byte) error {
			var v inventory
			if e := json.Unmarshal(raw, &v); e != nil {
				return e
			}
			for _, d := range v.Devices {
				if d.Revoked == nil {
					continue
				}
				for _, c := range d.Certificates {
					if c.Expires.After(now) {
						serial, ok := new(big.Int).SetString(c.Serial, 16)
						if !ok {
							return fmt.Errorf("invalid certificate serial")
						}
						entries = append(entries, x509.RevocationListEntry{SerialNumber: serial, RevocationTime: *d.Revoked})
					}
				}
			}
			return nil
		})
	})
	if e != nil {
		http.Error(w, "CRL unavailable", 503)
		return
	}
	der, e := p.signCRL(now, entries)
	if e != nil {
		http.Error(w, "CRL unavailable", 503)
		return
	}
	w.Header().Set("Content-Type", "application/pkix-crl")
	w.Header().Set("Content-Length", strconv.Itoa(len(der)))
	w.Write(der)
}

func (p *portal) signCRL(now time.Time, entries []x509.RevocationListEntry) ([]byte, error) {
	return x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(now.UnixNano()), ThisUpdate: now, NextUpdate: now.Add(time.Hour), RevokedCertificateEntries: entries}, p.ca, p.key)
}

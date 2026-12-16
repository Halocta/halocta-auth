// native-update applies only the published runtime explicitly assigned to this
// enrolled node. Root-owned code and the management CA are installed locally.
package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

const base = "/opt/halocta-site"
const receipt = "/etc/halocta-site/software-update.json"
const maxArchive = 1 << 30

var digestRE = regexp.MustCompile(`^[a-f0-9]{64}$`)
var jobRE = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

type control struct {
	client        *http.Client
	origin, token string
}
type update struct {
	Job    string `json:"job"`
	Digest string `json:"digest"`
	State  string `json:"state"`
}
type transaction struct {
	Update   update
	Previous string
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}
func save(t transaction) error {
	b, err := json.Marshal(t)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(receipt), ".software-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = os.Rename(f.Name(), receipt); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(receipt))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
func connect() (*control, error) {
	var n struct {
		URL   string `json:"management_url"`
		Token string `json:"node_token"`
		ID    string `json:"node_id"`
	}
	if err := readJSON("/var/lib/halocta-site/node/node.json", &n); err != nil {
		return nil, err
	}
	origin, err := url.Parse(n.URL)
	if err != nil || origin.Scheme != "https" || origin.Host == "" || origin.User != nil || origin.RawQuery != "" || origin.Fragment != "" || strings.Trim(origin.Path, "/") != "" || n.Token == "" {
		return nil, errors.New("invalid enrollment")
	}
	origin.Path = ""
	id, err := os.ReadFile("/etc/halocta-site/identity")
	if err != nil || strings.TrimSpace(string(id)) != origin.String()+"/"+n.ID {
		return nil, errors.New("installation identity mismatch")
	}
	pem, err := os.ReadFile("/etc/halocta-site/management.crt")
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("invalid management CA")
	}
	c := &http.Client{Timeout: 10 * time.Minute, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}, ResponseHeaderTimeout: 20 * time.Second}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &control{c, origin.String(), n.Token}, nil
}
func (c *control) call(method, suffix string, body io.Reader) (*http.Response, error) {
	req, err := http.NewRequest(method, c.origin+"/v1/node/software"+suffix, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	return c.client.Do(req)
}
func (c *control) report(u update) (int, error) {
	b, err := json.Marshal(u)
	if err != nil {
		return 0, err
	}
	r, err := c.call("POST", "", bytes.NewReader(b))
	if err != nil {
		return 0, err
	}
	defer r.Body.Close()
	if r.StatusCode != 204 {
		return r.StatusCode, fmt.Errorf("update report HTTP %d", r.StatusCode)
	}
	return 204, nil
}
func (c *control) stage(u update) error {
	dir, err := os.MkdirTemp(base, ".stage-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	r, err := c.call("GET", "/"+u.Job, nil)
	if err != nil {
		return err
	}
	defer r.Body.Close()
	if r.StatusCode != 200 || r.ContentLength <= 0 || r.ContentLength > maxArchive {
		return fmt.Errorf("invalid runtime response HTTP %d", r.StatusCode)
	}
	archive := filepath.Join(dir, "runtime.tgz")
	f, err := os.OpenFile(archive, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(r.Body, maxArchive+1))
	end := f.Close()
	if err != nil {
		return err
	}
	if end != nil {
		return end
	}
	if n != r.ContentLength || fmt.Sprintf("%x", h.Sum(nil)) != u.Digest {
		return errors.New("runtime checksum mismatch")
	}
	root := filepath.Join(dir, "root")
	if err := os.Mkdir(root, 0755); err != nil {
		return err
	}
	cmd := exec.Command("tar", "--numeric-owner", "--same-permissions", "-xzf", archive, "-C", root)
	if err := cmd.Run(); err != nil {
		return err
	}
	for _, p := range []string{"halocta/node-agent", "halocta/native-update", "halocta/native-ad-members"} {
		st, e := os.Stat(filepath.Join(root, p))
		if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0111 == 0 {
			return errors.New("incomplete release")
		}
	}
	if err := os.WriteFile(filepath.Join(root, "halocta/release-id"), []byte(u.Digest+"\n"), 0644); err != nil {
		return err
	}
	dest := filepath.Join(base, u.Digest)
	if existing, e := os.ReadFile(filepath.Join(dest, "halocta/release-id")); e == nil && strings.TrimSpace(string(existing)) == u.Digest {
		return nil
	}
	return os.Rename(root, dest)
}
func selectRelease(digest string) error {
	if !digestRE.MatchString(digest) {
		return errors.New("invalid release reference")
	}
	next := filepath.Join(base, ".current-next")
	if err := os.Remove(next); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Symlink(digest, next); err != nil {
		return err
	}
	return os.Rename(next, filepath.Join(base, "current"))
}
func startRelease(digest string) error {
	if err := selectRelease(digest); err != nil {
		return err
	}
	// systemd mount namespaces require a concrete RootDirectory, not a symlink.
	dir := "/etc/systemd/system/halocta-site.service.d"
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	conf := filepath.Join(dir, "native-release.conf")
	if err := os.WriteFile(conf+".next", []byte("[Service]\nRootDirectory="+filepath.Join(base, digest)+"\n"), 0644); err != nil {
		return err
	}
	if err := os.Rename(conf+".next", conf); err != nil {
		return err
	}
	if err := exec.Command("systemctl", "daemon-reload").Run(); err != nil {
		return err
	}
	_ = exec.Command("systemctl", "reset-failed", "halocta-site.service").Run()
	if err := exec.Command("systemctl", "restart", "halocta-site.service").Run(); err != nil {
		return err
	}
	if _, err := os.Stat("/etc/systemd/system/halocta-site-members.timer"); err == nil {
		if err := exec.Command("systemctl", "start", "halocta-site-members.service").Run(); err != nil {
			return err
		}
	}
	return nil
}

// The agent includes the DHCP lease snapshot in both its local status and
// heartbeat. Use the heartbeat's 1 MiB bound and reject truncated responses.
func healthyStatus(body io.Reader, digest string) bool {
	const maxStatus = 1 << 20
	var s struct {
		ConfigVersion int64 `json:"config_version"`
		Details       struct {
			Digest          string `json:"native_release"`
			ServiceRevision int64  `json:"service_revision"`
		} `json:"details"`
		Services []string `json:"services"`
		Status   map[string]struct {
			Reporting bool `json:"reporting"`
		} `json:"service_status"`
	}
	raw, err := io.ReadAll(io.LimitReader(body, maxStatus+1))
	if err != nil || len(raw) > maxStatus || json.Unmarshal(raw, &s) != nil {
		return false
	}
	if s.ConfigVersion <= 0 || s.Details.Digest != digest || s.Services == nil {
		return false
	}
	if len(s.Services) == 0 && s.Details.ServiceRevision <= 0 {
		return false
	}
	for _, service := range s.Services {
		if !s.Status[service].Reporting {
			return false
		}
	}
	return true
}

func healthy(digest string) bool {
	client := http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	defer client.CloseIdleConnections()
	for i := 0; i < 45; i++ {
		r, err := client.Get("http://127.0.0.1:8482/v1/local/status")
		if err == nil {
			ok := r.StatusCode == http.StatusOK && healthyStatus(r.Body, digest)
			r.Body.Close()
			if ok {
				return true
			}
		}
		time.Sleep(time.Second * 2)
	}
	return false
}

// A terminal receipt survives network loss. A switching/reverting receipt
// survives a power loss between changing the symlink and restarting systemd.
func complete(t *transaction) error {
	if t.Update.State == "switching" {
		current, err := os.Readlink(filepath.Join(base, "current"))
		if err != nil {
			return err
		}
		if current != t.Previous && current != t.Update.Digest {
			return errors.New("release changed outside this update")
		}
		if err := startRelease(t.Update.Digest); err == nil && healthy(t.Update.Digest) {
			t.Update.State = "installed"
		} else {
			t.Update.State = "reverting"
		}
		if t.Update.State == "installed" {
			if err := promoteUpdater(t.Update.Digest); err != nil {
				return err
			}
		}
		if err := save(*t); err != nil {
			return err
		}
	}
	if t.Update.State == "reverting" {
		if err := startRelease(t.Previous); err != nil {
			return err
		}
		if !healthy(t.Previous) {
			return errors.New("previous release not healthy")
		}
		t.Update.State = "rolled_back"
		return save(*t)
	}
	return nil
}

// The timer's executable stays independent of the candidate root so it can
// recover even if a power loss occurs with a broken candidate selected.
func promoteUpdater(digest string) error {
	source, err := os.Open(filepath.Join(base, digest, "halocta/native-update"))
	if err != nil {
		return err
	}
	defer source.Close()
	tmp, err := os.CreateTemp(base, ".updater-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = io.Copy(tmp, source); err == nil {
		err = tmp.Chmod(0755)
	}
	if err == nil {
		err = tmp.Sync()
	}
	end := tmp.Close()
	if err != nil {
		return err
	}
	if end != nil {
		return end
	}
	return os.Rename(tmp.Name(), filepath.Join(base, "updater"))
}
func pruneReleases(current, previous string) {
	entries, err := os.ReadDir(base)
	if err != nil {
		log.Print(err)
		return
	}
	for _, entry := range entries {
		name := entry.Name()
		if !entry.IsDir() || name == current || name == previous || !digestRE.MatchString(name) {
			continue
		}
		dir := filepath.Join(base, name)
		id, err := os.ReadFile(filepath.Join(dir, "halocta/release-id"))
		if err == nil && strings.TrimSpace(string(id)) == name {
			if err := os.RemoveAll(dir); err != nil {
				log.Print(err)
			}
		}
	}
}
func run() error {
	lock, err := os.OpenFile("/run/halocta-site-install.lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); errors.Is(err, syscall.EWOULDBLOCK) {
		return nil
	} else if err != nil {
		return err
	}
	var t transaction
	err = readJSON(receipt, &t)
	existing := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if existing {
		if err := complete(&t); err != nil {
			return err
		}

	}
	c, err := connect()
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if existing {
		code, err := c.report(t.Update)
		if err != nil && code != 409 {
			return err
		}
		if t.Update.State == "installed" && t.Previous != t.Update.Digest {
			pruneReleases(t.Update.Digest, t.Previous)
		}
		return os.Remove(receipt)
	}
	r, err := c.call("GET", "", nil)
	if err != nil {
		return err
	}
	defer r.Body.Close()
	if r.StatusCode == 204 {
		return nil
	}
	if r.StatusCode != 200 {
		return fmt.Errorf("update poll HTTP %d", r.StatusCode)
	}
	var u update
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&u); err != nil {
		return err
	}
	if !jobRE.MatchString(u.Job) || !digestRE.MatchString(u.Digest) {
		return errors.New("invalid update manifest")
	}
	previous, err := os.Readlink(filepath.Join(base, "current"))
	if err != nil || !digestRE.MatchString(previous) {
		return errors.New("invalid active release")
	}
	u.State = "applying"
	if _, err := c.report(u); err != nil {
		return err
	}
	t = transaction{u, previous}
	if previous == u.Digest {
		if healthy(previous) {
			t.Update.State = "installed"
		} else {
			t.Update.State = "failed"
		}
	} else if err := c.stage(u); err != nil {
		log.Print(err)
		t.Update.State = "failed"
	} else {
		t.Update.State = "switching"
	}
	if err := save(t); err != nil {
		return err
	}
	if err := complete(&t); err != nil {
		return err
	}

	if _, err := c.report(t.Update); err != nil {
		return err
	}
	if t.Update.State == "installed" && t.Previous != t.Update.Digest {
		pruneReleases(t.Update.Digest, t.Previous)
	}
	return os.Remove(receipt)
}
func main() {
	if len(os.Args) == 3 && os.Args[1] == "check-health" {
		if !digestRE.MatchString(os.Args[2]) || !healthy(os.Args[2]) {
			os.Exit(1)
		}
		return
	}
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

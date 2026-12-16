// native-ad-members maintains a private Samba service per configured join point
// on native systemd nodes. Creating a service does not join any domain.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"halocta/internal/model"
)

const (
	unitDir = "/run/systemd/system"
	prefix  = "halocta-native-ad-"
	sockets = "/run/halocta-native-members"
	trust   = "/var/lib/halocta-native-members"
)

var releasePath = regexp.MustCompile(`^/opt/halocta-site/[a-f0-9]{64}$`)

type service struct {
	socketDir string
	stateDir  string
	unit      string
}

func desiredUnits(root, installation string, routes []model.RadiusDomain) (map[string]service, error) {
	if !releasePath.MatchString(root) || installation == "" {
		return nil, errors.New("invalid native installation")
	}
	if err := model.ValidateRadiusDomains(routes); err != nil {
		return nil, err
	}
	units := make(map[string]service)
	for _, route := range routes {
		name := prefix + route.Join + ".service"
		if _, ok := units[name]; ok {
			continue
		} // Trusted domains can share a join point.
		realm, domain := strings.ToUpper(route.Realm), strings.ToUpper(route.Domain)
		key := sha256.Sum256([]byte(installation + "\n" + route.Join + "\n" + realm + "\n" + domain))
		machine := fmt.Sprintf("RA-%X", key[:6])
		member := service{
			socketDir: filepath.Join(sockets, route.Join),
			stateDir:  filepath.Join(trust, fmt.Sprintf("%x", key[:16])),
		}
		member.unit = fmt.Sprintf(`[Unit]
Description=Halocta Auth AD member %s
After=network-online.target
[Service]
Type=simple
RootDirectory=%s
MountAPIVFS=yes
PrivateDevices=yes
PrivateTmp=yes
TemporaryFileSystem=/run /etc/samba /var/cache/samba /var/log/samba
BindPaths=%s:/var/lib/samba
BindPaths=%s:/run/halocta/member
BindReadOnlyPaths=-/etc/resolv.conf:/etc/resolv.conf
BindReadOnlyPaths=-/etc/hosts:/etc/hosts
Environment=HALOCTA_WINBIND_REALM=%s HALOCTA_WINBIND_DOMAIN=%s HALOCTA_WINBIND_MACHINE=%s HALOCTA_SERVE_JOIN=1
Environment=PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
ExecStart=/bin/sh /opt/halocta/winbind-member.sh
Restart=always
RestartSec=3
UMask=0077
`, route.Join, root, member.stateDir, member.socketDir, realm, domain, machine)
		units[name] = member
	}
	return units, nil
}

func systemctl(args ...string) error {
	cmd := exec.Command("systemctl", args...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd.Run()
}

func reconcile(root string) error {
	var config struct {
		Config struct {
			Site *model.SiteSettings `json:"site"`
		} `json:"config"`
		Version int64 `json:"version"`
	}
	data, err := os.ReadFile("/var/lib/halocta-site/node/snapshot.json")
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err = json.Unmarshal(data, &config); err != nil {
		return err
	}
	if config.Version < 1 || config.Config.Site == nil {
		return errors.New("incomplete node snapshot")
	}
	id, err := os.ReadFile("/etc/halocta-site/identity")
	if err != nil {
		return err
	}
	var node struct {
		Services []string `json:"services"`
	}
	state, err := os.ReadFile("/var/lib/halocta-site/node/node.json")
	if err != nil {
		return err
	}
	if err = json.Unmarshal(state, &node); err != nil {
		return err
	}
	routes := config.Config.Site.RadiusDomains
	if node.Services != nil && !slices.Contains(node.Services, "radius") {
		routes = nil
	}
	desired, err := desiredUnits(root, strings.TrimSpace(string(id)), routes)
	if err != nil {
		return err
	}
	previous, err := filepath.Glob(filepath.Join(unitDir, prefix+"*.service"))
	if err != nil {
		return err
	}
	changed := false
	for _, p := range previous {
		if _, ok := desired[filepath.Base(p)]; ok {
			continue
		}
		if err := systemctl("stop", filepath.Base(p)); err != nil {
			return err
		}
		if err := os.Remove(p); err != nil {
			return err
		}
		changed = true
	}
	var names []string
	for name, member := range desired {
		names = append(names, name)
		path := filepath.Join(unitDir, name)
		old, err := os.ReadFile(path)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		for _, dir := range []string{member.socketDir, member.stateDir} {
			if err := os.MkdirAll(dir, 0700); err != nil {
				return err
			}
		}
		if bytes.Equal(old, []byte(member.unit)) {
			continue
		}
		if old != nil {
			if err := systemctl("stop", name); err != nil {
				return err
			}
		}
		if err := os.WriteFile(path+".new", []byte(member.unit), 0644); err != nil {
			return err
		}
		if err := os.Rename(path+".new", path); err != nil {
			return err
		}
		changed = true
	}
	if changed {
		if err := systemctl("daemon-reload"); err != nil {
			return err
		}
	}
	if len(names) == 0 {
		return nil
	}
	sort.Strings(names)
	return systemctl(append([]string{"start"}, names...)...)
}

func main() {
	if len(os.Args) != 2 {
		log.Fatal("expected native release root")
	}
	root, err := filepath.EvalSymlinks(os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	if err := reconcile(root); err != nil {
		log.Fatal(err)
	}
}

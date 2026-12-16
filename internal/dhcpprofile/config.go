package dhcpprofile

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"

	"halocta/internal/model"
)

type Config struct {
	Inputs []Input `json:"inputs"`
}

type Input struct {
	Network    string   `json:"network"`
	Generation int64    `json:"generation"`
	Mode       string   `json:"mode"`
	Interface  string   `json:"interface"`
	VLAN       int      `json:"vlan"`
	Subnet     string   `json:"subnet"`
	Listen     string   `json:"listen_address,omitempty"`
	Relay      []string `json:"relay_addresses,omitempty"`
	prefix     netip.Prefix
	peers      map[netip.Addr]bool
}

var (
	ifaceName   = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,15}$`)
	networkName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)
)

func ReadConfig(r io.Reader) (Config, error) {
	var cfg Config
	const limit = 1 << 20
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return cfg, err
	}
	if len(b) > limit {
		return cfg, errors.New("configuration exceeds 1 MiB")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&cfg); err != nil {
		return cfg, err
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return cfg, errors.New("unexpected data after configuration")
	}
	if err := cfg.validate(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

func (c *Config) validate() error {
	if c.Inputs == nil || len(c.Inputs) > 128 {
		return errors.New("expected at most 128 inputs")
	}
	seen := map[string]bool{}
	for i := range c.Inputs {
		s := &c.Inputs[i]
		if !networkName.MatchString(s.Network) || seen[s.Network] || s.Generation <= 0 {
			return fmt.Errorf("input %d: invalid network ID, duplicate or missing generation", i)
		}
		seen[s.Network] = true
		p, err := netip.ParsePrefix(s.Subnet)
		if err != nil || !p.Addr().Is4() || p != p.Masked() || p.Bits() < 1 || p.Bits() > 30 {
			return fmt.Errorf("%s: invalid IPv4 subnet", s.Network)
		}
		s.prefix = p
		if !ifaceName.MatchString(s.Interface) || s.Interface == "." || s.Interface == ".." || s.VLAN < 0 || s.VLAN > 4094 {
			return fmt.Errorf("%s: invalid interface or VLAN", s.Network)
		}
		s.peers = map[netip.Addr]bool{}
		if len(s.Relay) > 64 {
			return fmt.Errorf("%s: too many relay addresses", s.Network)
		}
		for _, raw := range s.Relay {
			ip, err := netip.ParseAddr(raw)
			if err != nil || !usableIPv4(raw) || s.peers[ip] {
				return fmt.Errorf("%s: invalid or duplicate relay address", s.Network)
			}
			s.peers[ip] = true
		}
		switch s.Mode {
		case "server", "mirror":
			if s.Listen != "" {
				return fmt.Errorf("%s: passive capture uses an interface only", s.Network)
			}
		case "relay":
			ap, err := netip.ParseAddrPort(s.Listen)
			if err != nil || !usableIPv4(ap.Addr().String()) || ap.Port() == 0 || len(s.peers) == 0 {
				return fmt.Errorf("%s: relay requires a specific IPv4 listener and trusted relay addresses", s.Network)
			}
		default:
			return fmt.Errorf("%s: unsupported mode %q", s.Network, s.Mode)
		}
	}
	return nil
}

type inputGroup struct {
	iface, listen string
	promisc       bool
	scopes        []Input
}

func (c Config) groups() []inputGroup {
	type key struct{ iface, listen string }
	groups := []inputGroup{}
	idx := map[key]int{}
	for _, s := range c.Inputs {
		k := key{s.Interface, s.Listen}
		i, ok := idx[k]
		if !ok {
			i = len(groups)
			idx[k] = i
			groups = append(groups, inputGroup{iface: k.iface, listen: k.listen})
		}
		g := &groups[i]
		g.promisc = g.promisc || s.Mode == "mirror"
		g.scopes = append(g.scopes, s)
	}
	return groups
}

func (g inputGroup) match(o model.DHCPObservation, src netip.Addr, vlan int) (Input, bool) {
	gi, _ := netip.ParseAddr(o.Relay)
	ci, _ := netip.ParseAddr(o.IP)
	var found *Input
	for i := range g.scopes {
		s := &g.scopes[i]
		// Relay transport carries no layer-2 client VLAN. A capture on a server's
		// explicit VLAN subinterface can arrive untagged after VLAN decapsulation.
		if s.Mode == "mirror" && s.VLAN != vlan || s.Mode == "server" && vlan != 0 && vlan != s.VLAN {
			continue
		}
		usableHost := func(ip netip.Addr) bool {
			return s.prefix.Contains(ip) && ip != s.prefix.Addr() && s.prefix.Contains(ip.Next())
		}
		if ci.IsValid() && !usableHost(ci) {
			continue
		}
		if gi.IsValid() {
			if s.Mode == "server" && len(s.peers) == 0 {
				continue
			}
			if !usableHost(gi) || (len(s.peers) > 0 && !s.peers[src]) {
				continue
			}
		} else if s.Mode == "relay" || len(s.peers) > 0 {
			continue
		}
		if found != nil {
			return Input{}, false
		}
		found = s
	}
	if found == nil {
		return Input{}, false
	}
	return *found, true
}

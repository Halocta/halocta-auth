package sitenode

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"

	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"halocta/internal/model"
)

type DHCPProgram struct {
	Name   string
	Config string
}
type sensorInput struct {
	Network    string   `json:"network"`
	Generation int64    `json:"generation"`
	Mode       string   `json:"mode"`
	Interface  string   `json:"interface"`
	VLAN       int      `json:"vlan"`
	Subnet     string   `json:"subnet"`
	Listen     string   `json:"listen_address,omitempty"`
	Relay      []string `json:"relay_addresses,omitempty"`
}

// PrepareDHCP renders a whole node assignment in a private staging directory.
// The persistent lease database is deliberately outside all configuration versions.
func PrepareDHCP(stage, state, node, hookDir string, config model.DHCPConfig) ([]DHCPProgram, error) {
	type object = map[string]any
	inputs := []sensorInput{}
	var subnets, classes []object
	var vendorOption bool
	var servers []model.DHCPNetwork
	var interfaces []string
	ids := map[uint32]bool{}
	direct := map[string]bool{}
	for _, n := range config.Networks {
		if node == "" || node != n.PrimaryNode && node != n.StandbyNode {
			return nil, errors.New("DHCP assignment belongs to another node")
		}
		if n.Interface == "" || n.Interface == "*" || strings.ContainsAny(n.Interface, "/\\\x00") {
			return nil, errors.New("a specific network interface is required")
		}
		prefix, err := netip.ParsePrefix(n.CIDR)
		if err != nil || !prefix.Addr().Is4() {
			return nil, fmt.Errorf("invalid DHCPv4 subnet on %s", n.ID)
		}
		i := sensorInput{n.ID, n.Generation, n.Mode, n.Interface, n.VLAN, n.CIDR, "", n.RelayIPs}
		wire, err := n.WireOptions()
		if err != nil {
			return nil, fmt.Errorf("network %s: %w", n.ID, err)
		}
		switch n.Mode {
		case "mirror":
		case "relay":
			ip := n.PrimaryIP
			if node == n.StandbyNode {
				ip = n.StandbyIP
			}
			if addr, err := netip.ParseAddr(ip); err != nil || !addr.Is4() || addr.IsUnspecified() {
				return nil, errors.New("relay requires a local IPv4 address")
			}
			i.Listen = net.JoinHostPort(ip, "67")
		case "server":
			// A raw Ethernet interface must be named explicitly including any OS VLAN subinterface.
			// A relayed scope is chosen by giaddr. Direct broadcast scopes are chosen by interface.
			if len(n.RelayIPs) == 0 {
				if direct[n.Interface] {
					return nil, fmt.Errorf("multiple directly attached subnets on %s", n.Interface)
				}
				direct[n.Interface] = true
			}
			start, e1 := netip.ParseAddr(n.PoolStart)
			end, e2 := netip.ParseAddr(n.PoolEnd)
			if e1 != nil || e2 != nil || !prefix.Contains(start) || !prefix.Contains(end) || start.Compare(end) > 0 {
				return nil, fmt.Errorf("invalid address pool on %s", n.ID)
			}
			id := model.DHCPSubnetID(n.ID)
			if ids[id] || id == 0 || id == 0xffffffff {
				return nil, errors.New("subnet ID collision")
			}
			ids[id] = true
			sub := object{"id": id, "subnet": n.CIDR, "pools": []object{{"pool": n.PoolStart + " - " + n.PoolEnd}}, "valid-lifetime": n.LeaseSeconds}
			if len(n.RelayIPs) > 0 {
				name := fmt.Sprintf("relay-%d", id)
				var permitted []string
				for _, ip := range n.RelayIPs {
					addr, err := netip.ParseAddr(ip)
					if err != nil || !addr.Is4() {
						return nil, fmt.Errorf("invalid relay address on %s", n.ID)
					}
					permitted = append(permitted, "pkt.src == "+addr.String())
				}
				classes = append(classes, object{"name": name, "test": "not (pkt4.giaddr == 0.0.0.0) and ( " + strings.Join(permitted, " or ") + " )"})
				sub["client-class"] = name
			} else {
				sub["interface"] = n.Interface
				sub["client-class"] = "direct"
				if !slices.ContainsFunc(classes, func(c object) bool { return c["name"] == "direct" }) {
					classes = append(classes, object{"name": "direct", "test": "pkt4.giaddr == 0.0.0.0"})
				}
			}
			var options []object
			if n.Gateway != "" {
				options = append(options, object{"name": "routers", "data": n.Gateway})
			}
			if len(n.DNS) > 0 {
				options = append(options, object{"name": "domain-name-servers", "data": strings.Join(n.DNS, ", ")})
			}
			for _, option := range wire {
				options = append(options, object{"code": option.Code, "csv-format": false, "data": hex.EncodeToString(option.Data)})
				if option.Code == 43 {
					vendorOption = true
				}
			}
			if len(options) > 0 {
				sub["option-data"] = options
			}
			subnets = append(subnets, sub)
			if !slices.Contains(interfaces, n.Interface) {
				interfaces = append(interfaces, n.Interface)
			}
			if len(servers) > 0 {
				first := servers[0]
				if n.PrimaryNode != first.PrimaryNode || n.StandbyNode != first.StandbyNode || n.StandbyNode != "" && (n.PrimaryIP != first.PrimaryIP || n.StandbyIP != first.StandbyIP || n.HAKey != first.HAKey) {
					return nil, errors.New("inconsistent Kea HA peer assignment")
				}
			}
			servers = append(servers, n)
		default:
			return nil, fmt.Errorf("unknown DHCP mode %q", n.Mode)
		}
		inputs = append(inputs, i)
	}
	var progs []DHCPProgram
	add := func(name string, body any) error {
		raw, err := json.MarshalIndent(body, "", "  ")
		if err != nil {
			return err
		}
		path := filepath.Join(stage, name+".json")
		if err = os.WriteFile(path, raw, 0600); err != nil {
			return err
		}
		progs = append(progs, DHCPProgram{name, path})
		return nil
	}
	if len(inputs) > 0 {
		if err := add("dhcp-sensor", object{"inputs": inputs}); err != nil {
			return nil, err
		}
	}
	if len(servers) == 0 {
		return progs, nil
	}

	socket := object{"socket-type": "unix", "socket-name": filepath.Join(state, "sockets", "dhcp4.sock")}
	dhcp := object{
		"interfaces-config": object{"interfaces": interfaces, "service-sockets-require-all": true},
		"subnet4":           subnets, "valid-lifetime": 3600, "control-sockets": []object{socket},
		"multi-threading": object{"enable-multi-threading": false},
		"lease-database":  object{"type": "memfile", "persist": true, "name": filepath.Join(state, "leases4.csv"), "lfc-interval": 3600},
		"loggers":         []object{{"name": "kea-dhcp4", "severity": "INFO", "output-options": []object{{"output": "stdout"}}}, {"name": "kea-dhcp4.commands", "severity": "WARN"}},
	}
	if len(classes) > 0 {
		dhcp["client-classes"] = classes
	}
	if vendorOption {
		// Kea's fallback interprets option 43 as suboptions. Vendors may also
		// define an opaque payload, so preserve the operator's exact bytes.
		dhcp["option-def"] = []object{{"name": "vendor-encapsulated-options", "code": 43, "type": "binary"}}
	}
	leaseCommands := object{"library": filepath.Join(hookDir, "libdhcp_lease_cmds.so")}
	dhcp["hooks-libraries"] = []object{leaseCommands}
	n := servers[0]
	if n.StandbyNode != "" {
		role := "primary"
		selfIP := n.PrimaryIP
		if node == n.StandbyNode {
			role = "standby"
			selfIP = n.StandbyIP
		}
		tls, err := dhcpIdentity(stage, n.HAKey, selfIP)
		if err != nil {
			return nil, err
		}
		dhcp["multi-threading"] = object{"enable-multi-threading": true, "thread-pool-size": 2, "packet-queue-size": 64}
		relation := object{
			"this-server-name": role, "mode": "hot-standby",
			"multi-threading":      object{"enable-multi-threading": true, "http-dedicated-listener": true, "http-listener-threads": 1, "http-client-threads": 1},
			"require-client-certs": true, "restrict-commands": true,
			"heartbeat-delay": 5000, "max-response-delay": 15000, "max-ack-delay": 5000, "max-unacked-clients": 5,
			"peers": []object{{"name": "primary", "role": "primary", "url": "https://" + n.PrimaryIP + ":8474/"}, {"name": "standby", "role": "standby", "url": "https://" + n.StandbyIP + ":8474/"}},
		}
		for k, v := range tls {
			relation[k] = v
		}
		dhcp["hooks-libraries"] = []object{leaseCommands, {"library": filepath.Join(hookDir, "libdhcp_ha.so"), "parameters": object{"high-availability": []object{relation}}}}
	}
	if err := add("kea-dhcp4", object{"Dhcp4": dhcp}); err != nil {
		return nil, err
	}
	return progs, nil
}

// Both members receive a unique random group secret through their authenticated
// configuration channel. Derive a pair-scoped trust anchor; issue an ephemeral,
// locally generated leaf key so that it never leaves this node.
func dhcpIdentity(stage, secret, ip string) (map[string]string, error) {
	if len(secret) < 32 || net.ParseIP(ip).To4() == nil {
		return nil, errors.New("missing HA credentials or address")
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("Halocta Auth Kea HA trust anchor v1"))
	seed := mac.Sum(nil)
	var caKey *ecdsa.PrivateKey
	for {
		var err error
		caKey, err = ecdsa.ParseRawPrivateKey(elliptic.P256(), seed)
		if err == nil {
			break
		}
		h := sha256.Sum256(seed)
		seed = h[:]
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Halocta Auth DHCP HA pair"}, NotBefore: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC), IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	issuer, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	leaf := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: ip}, NotBefore: time.Now().Add(-24 * time.Hour), NotAfter: ca.NotAfter, IPAddresses: []net.IP{net.ParseIP(ip)}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	cert, err := x509.CreateCertificate(rand.Reader, leaf, issuer, &key.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	keyBytes, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	files := map[string]*pem.Block{"trust-anchor": {Type: "CERTIFICATE", Bytes: caDER}, "cert-file": {Type: "CERTIFICATE", Bytes: cert}, "key-file": {Type: "EC PRIVATE KEY", Bytes: keyBytes}}
	paths := map[string]string{}
	for k, b := range files {
		p := filepath.Join(stage, k+".pem")
		if err := os.WriteFile(p, pem.EncodeToMemory(b), 0600); err != nil {
			return nil, err
		}
		paths[k] = p
	}
	return paths, nil
}

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"time"

	"halocta/internal/model"
	"halocta/internal/sitenode"
)

type dhcpProcess struct {
	cmd  *exec.Cmd
	done chan struct{}
	err  error // published by close(done)
}
type dhcpGroup struct {
	dir      string
	programs []sitenode.DHCPProgram
	children []*dhcpProcess
}
type dhcpRuntime struct {
	agent         *agent
	root          string
	active        model.DHCPConfig
	group         *dhcpGroup
	leases        *model.DHCPLeaseSnapshot
	leaseCheck    time.Time
	leaseRevision int64
}

func (a *agent) runDHCP(ctx context.Context) {
	r := dhcpRuntime{agent: a, root: filepath.Join(a.stateDir, "dhcp")}
	if err := os.MkdirAll(r.root, 0700); err != nil {
		r.report("error", 0, err)
		return
	}
	lock, err := lockDHCP(filepath.Join(r.root, "agent.lock"))
	if err != nil {
		r.report("error", 0, err)
		return
	}
	defer lock.Close()
	// A crash may leave a private staging directory. The active assignment
	// is restored from active.json and always generates fresh leaf keys.
	if dirs, err := filepath.Glob(filepath.Join(r.root, "config-*")); err == nil {
		for _, dir := range dirs {
			os.RemoveAll(dir)
		}
	}
	defer func() {
		if r.group != nil {
			r.group.stop()
			os.RemoveAll(r.group.dir)
		}
	}()
	path := filepath.Join(r.root, "active.json")
	var cached model.DHCPConfig
	if raw, err := os.ReadFile(path); err == nil {
		if err := json.Unmarshal(raw, &cached); err != nil {
			r.report("error", 0, err)
		} else if err := r.apply(ctx, cached); err != nil {
			r.report("error", cached.Revision, err)
		}
	}
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for ctx.Err() == nil {
		raw, err := a.send(ctx, a.client, http.MethodGet, "/v1/node/dhcp", "", nil)
		fetchErr := err
		if err == nil {
			var next model.DHCPConfig
			if err = json.Unmarshal(raw, &next); err == nil {
				if next.Revision < r.active.Revision {
					err = errors.New("DHCP revision is older than the local assignment")
				} else {
					err = r.apply(ctx, next)
					if err == nil {
						cached = next
					}
				}
			}
			if err != nil {
				r.report("error", next.Revision, err)
			}
		} else if e := refused(err); e != nil && (e.code == http.StatusUnauthorized || e.code == http.StatusForbidden) {
			// A rejected credential cannot keep serving its old DHCP subnets.
			if r.group != nil {
				r.group.stop()
				os.RemoveAll(r.group.dir)
				r.group = nil
			}
			cached = model.DHCPConfig{Revision: r.active.Revision, Networks: []model.DHCPNetwork{}}
			r.active = cached
			if saveErr := r.save(cached); saveErr != nil {
				_ = os.Remove(path)
				r.report("error", cached.Revision, saveErr)
			} else {
				r.report("disabled", cached.Revision, nil)
			}
		} else if r.group == nil && len(cached.Networks) > 0 {
			if e := r.apply(ctx, cached); e != nil {
				r.report("error", cached.Revision, e)
			}
		} else if r.group != nil && !r.group.alive() {
			if e := r.apply(ctx, r.active); e != nil {
				r.report("error", r.active.Revision, e)
			}
		}
		if fetchErr != nil && refused(fetchErr) == nil && r.group != nil && r.group.alive() {
			r.report(r.state(), r.active.Revision, nil)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
func (r *dhcpRuntime) report(state string, desired int64, issue error) {
	rep := serviceStatus{Reporting: state == "running" || state == "disabled", State: state, Revision: r.active.Revision, DesiredRevision: desired, Networks: len(r.active.Networks), SubnetOptions: true}
	var leases *model.DHCPLeaseSnapshot
	if state == "running" && r.group != nil {
		for _, p := range r.group.programs {
			if p.Name == "kea-dhcp4" {
				result, ready := keaStatus(filepath.Join(r.root, "sockets", "dhcp4.sock"))
				rep.Reporting = ready
				rep.HA = result
				if ready {
					now := time.Now()
					if r.leaseRevision != r.active.Revision || now.Sub(r.leaseCheck) >= 20*time.Second {
						r.leases = captureDHCPLeases(filepath.Join(r.root, "sockets", "dhcp4.sock"), r.active.Networks, now)
						r.leaseRevision, r.leaseCheck = r.active.Revision, now
					}
					leases = r.leases
				}
			}
		}
	}
	if issue != nil {
		rep.Error = issue.Error()
	}
	r.agent.mu.Lock()
	previous := r.agent.dhcpReport
	r.agent.dhcpReport = &rep
	r.agent.dhcpLeases = leases
	r.agent.mu.Unlock()
	if issue != nil && (previous == nil || previous.Error != rep.Error) {
		r.agent.log.Warn("site DHCP configuration", "revision", desired, "error", issue)
	}
}
func (r *dhcpRuntime) apply(ctx context.Context, next model.DHCPConfig) error {
	equal := reflect.DeepEqual(next.Networks, r.active.Networks) || len(next.Networks) == 0 && len(r.active.Networks) == 0
	if equal && (len(next.Networks) == 0 || r.group != nil && r.group.alive()) {
		if next.Revision != r.active.Revision {
			if err := r.save(next); err != nil {
				return err
			}
		}
		r.active = next
		r.report(r.state(), next.Revision, nil)
		return nil
	}
	if err := os.MkdirAll(r.root, 0700); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(r.root, "sockets"), 0750); err != nil {
		return err
	}
	if err := os.Chmod(filepath.Join(r.root, "sockets"), 0750); err != nil {
		return err
	}
	stage, err := os.MkdirTemp(r.root, "config-")
	if err != nil {
		return err
	}
	discard := true
	defer func() {
		if discard {
			os.RemoveAll(stage)
		}
	}()
	hooks := envOr("HALOCTA_KEA_HOOKS", "/usr/lib/x86_64-linux-gnu/kea/hooks")
	progs, err := sitenode.PrepareDHCP(stage, r.root, r.agent.state.NodeID, hooks, next)
	if err != nil {
		return err
	}
	candidate := &dhcpGroup{dir: stage, programs: progs}
	for _, p := range progs {
		if err := r.check(ctx, p); err != nil {
			return err
		}
	}
	r.report("applying", next.Revision, nil)
	old := r.group
	if old != nil {
		old.stop()
	}
	err = r.start(ctx, candidate, next)
	if err == nil {
		err = r.save(next)
	}
	if err != nil {
		candidate.stop()
		if old != nil && ctx.Err() == nil {
			if restore := r.start(ctx, old, r.active); restore != nil {
				old.stop()
				return fmt.Errorf("%w (restoring previous assignment: %v)", err, restore)
			}
		}
		return err
	}
	if old != nil {
		os.RemoveAll(old.dir)
	}
	r.active = next
	r.group = candidate
	discard = false
	r.report(r.state(), next.Revision, nil)
	return nil
}
func (r *dhcpRuntime) state() string {
	if len(r.active.Networks) == 0 {
		return "disabled"
	}
	return "running"
}
func (r *dhcpRuntime) save(next model.DHCPConfig) error {
	if err := os.MkdirAll(r.root, 0700); err != nil {
		return err
	}
	b, err := json.Marshal(next)
	if err != nil {
		return err
	}
	return writeDurable(filepath.Join(r.root, "active.json"), b)
}
func (r *dhcpRuntime) check(ctx context.Context, p sitenode.DHCPProgram) error {
	path, err := r.agent.serviceBinary(p.Name)
	if err != nil {
		return err
	}
	args := []string{"-t", p.Config}
	if p.Name == "dhcp-sensor" {
		args = []string{"-check", "-config", p.Config}
	}
	c, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(c, path, args...)
	cmd.Env = r.environment()
	out, err := cmd.CombinedOutput()
	if err != nil {
		s := strings.TrimSpace(string(out))
		if len(s) > 400 {
			s = s[len(s)-400:]
		}
		return fmt.Errorf("%s configuration check: %w %s", p.Name, err, s)
	}
	return nil
}
func (r *dhcpRuntime) environment() []string {
	env := []string{"KEA_PIDFILE_DIR=" + r.root, "KEA_LOCKFILE_DIR=" + r.root, "KEA_LOGGER_DESTINATION=stdout", "KEA_DHCP_DATA_DIR=" + r.root, "KEA_CONTROL_SOCKET_DIR=" + filepath.Join(r.root, "sockets")}
	for _, key := range []string{"PATH", "LD_LIBRARY_PATH", "KEA_LFC_EXECUTABLE", "LANG", "TZ"} {
		if value, ok := os.LookupEnv(key); ok {
			env = append(env, key+"="+value)
		}
	}
	return env
}
func (r *dhcpRuntime) start(ctx context.Context, g *dhcpGroup, cfg model.DHCPConfig) error {
	// Kea's raw sockets can otherwise start on only part of a multi-interface
	// assignment, or coexist with another local DHCP server due to SO_REUSEADDR.
	checked := map[string]bool{}
	for _, n := range cfg.Networks {
		if n.Mode != "server" {
			continue
		}
		iface, err := net.InterfaceByName(n.Interface)
		if err != nil {
			return err
		}
		addrs, err := iface.Addrs()
		if err != nil {
			return err
		}
		if len(n.RelayIPs) == 0 && n.VLAN > 0 {
			id := interfaceVLAN("/proc/net/vlan", n.Interface)
			if id == nil {
				return fmt.Errorf("%s must be an 802.1Q subinterface for VLAN %d", n.Interface, n.VLAN)
			}
			if *id != n.VLAN {
				return fmt.Errorf("VLAN ID on %s does not match %d", n.Interface, n.VLAN)
			}
		}
		validSubnet := len(n.RelayIPs) > 0
		prefix, _ := netip.ParsePrefix(n.CIDR)
		start, _ := netip.ParseAddr(n.PoolStart)
		end, _ := netip.ParseAddr(n.PoolEnd)
		v4 := false
		for _, a := range addrs {
			ip, _, e := net.ParseCIDR(a.String())
			if e != nil || ip.To4() == nil {
				continue
			}
			v4 = true
			local, _ := netip.ParseAddr(ip.String())
			if prefix.Contains(local) {
				validSubnet = true
			}
			if start.Compare(local) <= 0 && end.Compare(local) >= 0 {
				return fmt.Errorf("pool includes local address %s", local)
			}
			if checked[n.Interface] {
				continue
			}
			probe, e := net.ListenUDP("udp4", &net.UDPAddr{IP: ip, Port: 67})
			if e != nil {
				return fmt.Errorf("DHCP port on %s: %w", n.Interface, e)
			}
			probe.Close()
		}
		checked[n.Interface] = true
		if !validSubnet {
			return fmt.Errorf("%s requires a local address in %s for a directly attached subnet", n.Interface, n.CIDR)
		}
		if !v4 || iface.Flags&net.FlagUp == 0 {
			return fmt.Errorf("interface %s requires an active IPv4 address", n.Interface)
		}
	}
	ready := filepath.Join(g.dir, "sensor.ready")
	if err := os.Remove(ready); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, p := range g.programs {
		path, err := r.agent.serviceBinary(p.Name)
		if err != nil {
			return err
		}
		args := []string{"-c", p.Config}
		if p.Name == "dhcp-sensor" {
			args = []string{"-config", p.Config, "-spool", r.agent.spoolDir, "-ready-file", ready}
		}
		cmd := exec.Command(path, args...)
		guardDHCPChild(cmd)
		cmd.Env = r.environment()
		cmd.Stderr = os.Stderr
		cmd.Stdout = os.Stdout
		if err := cmd.Start(); err != nil {
			return err
		}
		proc := &dhcpProcess{cmd: cmd, done: make(chan struct{})}
		g.children = append(g.children, proc)
		go func() { proc.err = cmd.Wait(); close(proc.done) }()
		deadline := time.NewTimer(6 * time.Second)
		tick := time.NewTicker(50 * time.Millisecond)
		for {
			ok := false
			switch p.Name {
			case "dhcp-sensor":
				_, e := os.Stat(ready)
				ok = e == nil
			case "kea-dhcp4":
				_, ok = keaStatus(filepath.Join(r.root, "sockets", "dhcp4.sock"))

			}
			if ok {
				break
			}
			var e error
			select {
			case <-ctx.Done():
				e = ctx.Err()
			case <-deadline.C:
				e = fmt.Errorf("%s readiness timeout", p.Name)
			case <-proc.done:
				e = fmt.Errorf("%s stopped during startup: %v", p.Name, proc.err)
			case <-tick.C:
			}
			if e != nil {
				deadline.Stop()
				tick.Stop()
				return e
			}
		}
		tick.Stop()
		deadline.Stop()
	}
	return nil
}
func keaStatus(path string) (*dhcpHAHealth, bool) {
	c, err := net.DialTimeout("unix", path, 150*time.Millisecond)
	if err != nil {
		return nil, false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(300 * time.Millisecond))
	if _, err = c.Write([]byte(`{"command":"status-get"}`)); err != nil {
		return nil, false
	}
	var reply struct {
		Result    *int `json:"result"`
		Arguments struct {
			Sockets struct {
				Status string `json:"status"`
			} `json:"sockets"`
			HA []struct {
				Servers struct {
					Local  struct{ Role, State string } `json:"local"`
					Remote struct {
						State       string `json:"last-state"`
						InTouch     bool   `json:"in-touch"`
						Interrupted bool   `json:"communication-interrupted"`
					} `json:"remote"`
				} `json:"ha-servers"`
			} `json:"high-availability"`
		} `json:"arguments"`
	}
	if json.NewDecoder(c).Decode(&reply) != nil || reply.Result == nil || *reply.Result != 0 {
		return nil, false
	}
	ready := reply.Arguments.Sockets.Status == "ready"
	if len(reply.Arguments.HA) == 0 {
		return nil, ready
	}
	servers := reply.Arguments.HA[0].Servers
	return &dhcpHAHealth{Role: servers.Local.Role, State: servers.Local.State, PeerState: servers.Remote.State, PeerReachable: servers.Remote.InTouch && !servers.Remote.Interrupted}, ready
}

func (g *dhcpGroup) alive() bool {
	if len(g.programs) != len(g.children) {
		return false
	}
	for _, p := range g.children {
		select {
		case <-p.done:
			return false
		default:
		}
	}
	return true
}
func (g *dhcpGroup) stop() {
	for i := len(g.children) - 1; i >= 0; i-- {
		_ = g.children[i].cmd.Process.Signal(syscall.SIGTERM)
	}
	for _, p := range g.children {
		select {
		case <-p.done:
		case <-time.After(3 * time.Second):
			p.cmd.Process.Kill()
			<-p.done
		}
	}
	g.children = nil
}

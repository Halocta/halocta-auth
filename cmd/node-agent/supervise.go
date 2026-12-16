package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

// Supervising the protocol services is what makes a site one command to
// deploy (docs/design-distributed.md, section 17): the agent starts the
// services this node runs and keeps them running, so a site needs the
// image, the management node's address and — the first time — the
// enrollment token, and nothing else.

// serviceProc is one of the programs a protocol service runs as.
type serviceProc struct {
	name string // the program, and how its lines are told in the log
	// args is the program's command line, from what this agent is set to.
	args func(a *agent) []string
	// ready says whether the program is up and serving. A program that
	// follows one with a readiness in its service is started only once
	// that one is ready. nil: nothing to wait for.
	ready func(a *agent) bool
}

// protocolService is a protocol service the agent can run on this node.
type protocolService struct {
	name  string // as named in -services
	procs []serviceProc
	// engine is the program in procs that serves the devices. The RADIUS
	// service is two: an auth-sidecar that decides, and FreeRADIUS that
	// talks to the devices and asks it. The engine is what is started again
	// when what it reads at start changes, and the one that has to be
	// running for the service to count as answering.
	engine string
	// stats is where the service tells how it is doing; nil, it is not
	// asked.
	stats func(a *agent) string
}

var protocolServices = map[string]protocolService{
	"tacacs": {
		name: "tacacs",
		procs: []serviceProc{{name: "tacacsd", args: func(a *agent) []string {
			return []string{
				"-listen", a.tacacsListen,
				"-config-url", a.localURL() + "/v1/local/config",
				"-spool-dir", a.spoolDir,
				"-diag-listen", a.tacacsDiag,
			}
		}}},
		engine: "tacacsd",
		stats:  func(a *agent) string { return "http://" + a.tacacsDiag + "/stats" },
	},
	"radius": {
		name: "radius",
		procs: []serviceProc{
			// First the one that decides, then the one that asks it.
			{name: "auth-sidecar", args: func(a *agent) []string {
				return []string{
					"-listen", a.sidecarListen,
					"-config-url", a.localURL() + "/v1/local/config",
					"-spool-dir", a.spoolDir,
					"-diag-listen", a.sidecarDiag,
				}
			}, ready: func(a *agent) bool { return a.serves("http://" + a.sidecarListen + "/v1/healthz") }},
			// In the foreground, with its log on stdout — so it is among
			// the agent's own lines, prefixed — and told where its
			// configuration is: the one that points at what the agent
			// writes (radius.go).
			{name: "freeradius", args: func(a *agent) []string {
				return []string{"-f", "-l", "stdout", "-d", a.radiusConfig}
			}},
		},
		engine: "freeradius",
		stats:  func(a *agent) string { return "http://" + a.sidecarDiag + "/stats" },
	},
}

const (
	serviceCheckEvery = 500 * time.Millisecond
	serviceRestartsIn = 2 * time.Second // after a service that ran a while
	// A service that keeps dying within serviceFlapWindow backs off
	// further each time, up to serviceBackoffMax.
	serviceFlapWindow = 10 * time.Second
	serviceBackoffMax = 30 * time.Second
	// A service gets this long to leave cleanly: tacacsd and the
	// auth-sidecar flush the events they still hold before they go.
	serviceStopPatience = 25 * time.Second
)

// localURL is where this agent serves the protocol services.
func (a *agent) localURL() string { return "http://" + a.listen }

// serves says whether a local endpoint answers an HTTP request.
func (a *agent) serves(url string) bool {
	resp, err := a.client.Get(url)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

// serviceBinary finds a service's program: next to the agent's own, else
// on the path.
func (a *agent) serviceBinary(name string) (string, error) {
	if a.binDir != "" {
		if path, err := exec.LookPath(filepath.Join(a.binDir, name)); err == nil {
			return path, nil
		}
	}
	return exec.LookPath(name)
}

// supervised is one of the node's services' programs and the process
// running it.
type supervised struct {
	srv   protocolService // the service it is part of
	proc  serviceProc     // the program it runs
	path  string
	cmd   *exec.Cmd
	up    time.Time // when the process was started
	retry time.Time // not started again before this
	// restart is set when the process is being stopped in order to start
	// it again at once: what it reads when it starts has changed. It then
	// does not wait out a backoff, and its leaving is no news of a fault.
	restart bool
	backoff time.Duration
	// after is the program of the service that comes before this one, when
	// it has a readiness this one waits for.
	after *supervised
	// announced: that it is waiting was said, so that it is said once.
	announced bool
	// how it ended, for the log
	exitErr error
	done    chan struct{} // closed once the process has been waited for
}

// engine is whether a service's engine was running, and since when it last
// changed.
type engine struct {
	running bool
	since   time.Time
}

// setEngine notes that a service's engine has started or left.
func (a *agent) setEngine(service string, running bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.engines == nil {
		a.engines = map[string]engine{}
	}
	a.engines[service] = engine{running: running, since: a.now()}
}

// engineAnswers says whether a service's engine is there to serve. The
// agent only knows what it runs itself: a service it does not is taken to
// be answering. One that has just started or left is given a moment: an
// engine started again for a change to its configuration is back in tens
// of milliseconds, and that is no outage to report.
func (a *agent) engineAnswers(service string) bool {
	a.mu.Lock()
	e, known := a.engines[service]
	a.mu.Unlock()
	return !known || e.running || a.now().Sub(e.since) < engineGrace
}

// engineGrace is how long after an engine started it may take to be ready,
// or after it left before its not being there counts.
const engineGrace = 2 * time.Second

// supervise runs the named services until ctx is done, starting one again
// when it exits, and ends them cleanly before it returns.
func (a *agent) supervise(ctx context.Context, names []string) error {
	// Every process reports its exit once, into a channel that has room for
	// all of them: when the agent stops, the last ones to leave have to be
	// able to, with no one left to hear them.
	exited := make(chan *supervised, processesOf(names))
	var order []*supervised
	for _, name := range names {
		srv, known := protocolServices[name]
		if !known {
			a.log.Warn("this agent does not run that service", "service", name)
			continue
		}
		var group []*supervised
		for _, proc := range srv.procs {
			path, err := a.serviceBinary(proc.name)
			if err != nil {
				// Not leaving the ones already running behind.
				a.stopServices(order)
				return fmt.Errorf("service %s: %w", name, err)
			}
			s := &supervised{srv: srv, proc: proc, path: path, backoff: serviceRestartsIn}
			// In the order the service names them: what follows a program
			// with a readiness waits for it.
			if len(group) > 0 && group[len(group)-1].proc.ready != nil {
				s.after = group[len(group)-1]
			}
			order = append(order, s)
			group = append(group, s)
		}
		for _, s := range group {
			a.startService(s, exited)
		}
	}
	if len(order) == 0 {
		return errors.New("no service to run: pass -services")
	}
	t := time.NewTicker(serviceCheckEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			a.stopServices(order)
			return nil
		case service := <-a.restart:
			// What the service's engine reads when it starts has changed.
			// It is ended, and started again as soon as it has left.
			for _, s := range order {
				if s.srv.name == service && s.proc.name == s.srv.engine && s.cmd != nil {
					s.restart = true
					s.end()
				}
			}
		case s := <-exited:
			ran := a.now().Sub(s.up)
			s.cmd = nil
			a.setEngine(s.srv.name, false)
			if s.restart {
				s.restart, s.backoff = false, serviceRestartsIn
				a.log.Info("the service is started again: what it reads when it starts has changed",
					"service", s.srv.name, "program", s.proc.name, "ran", ran.Round(time.Millisecond))
				a.startService(s, exited)
				continue
			}
			if ran >= serviceFlapWindow {
				s.backoff = serviceRestartsIn
			} else if s.backoff *= 2; s.backoff > serviceBackoffMax {
				s.backoff = serviceBackoffMax
			}
			s.retry = a.now().Add(s.backoff)
			a.log.Error("service exited; starting it again", "service", s.srv.name, "program", s.proc.name,
				"err", s.exitErr, "ran", ran.Round(time.Millisecond), "in", s.backoff)
		case <-t.C:
			for _, s := range order {
				if s.cmd == nil && !a.now().Before(s.retry) {
					a.startService(s, exited)
				}
			}
		}
	}
}

// processesOf is how many programs the named services run, of those the
// agent knows.
func processesOf(names []string) int {
	n := 0
	for _, name := range names {
		if srv, known := protocolServices[name]; known {
			n += len(srv.procs)
		}
	}
	return n
}

// startService runs a service's program. One that will not start is tried
// again at the next check; so is one that waits for the program before it
// to be ready.
func (a *agent) startService(s *supervised, exited chan<- *supervised) {
	if s.after != nil && (s.after.cmd == nil || !s.after.proc.ready(a)) {
		// FreeRADIUS opens its bridge to the auth-sidecar when it starts,
		// and will not start without the sidecar there — which on a first
		// deployment it is not until the first snapshot has arrived.
		if !s.announced {
			s.announced = true
			a.log.Info("waiting for a program of the service to be ready before starting another",
				"service", s.srv.name, "program", s.proc.name, "after", s.after.proc.name)
		}
		s.retry = a.now().Add(serviceCheckEvery)
		return
	}
	s.announced = false
	cmd := exec.Command(s.path, s.proc.args(a)...)
	prefix := s.proc.name + ": "
	cmd.Stdout, cmd.Stderr = &lineWriter{w: os.Stdout, prefix: prefix, fresh: true},
		&lineWriter{w: os.Stderr, prefix: prefix, fresh: true}
	s.done = make(chan struct{})
	if err := cmd.Start(); err != nil {
		close(s.done)
		s.retry = a.now().Add(s.backoff)
		a.log.Error("could not start a service; trying again", "service", s.srv.name, "path", s.path, "err", err)
		return
	}
	s.cmd, s.up = cmd, a.now()
	if s.proc.name == s.srv.engine {
		a.setEngine(s.srv.name, true)
	}
	a.log.Info("service started", "service", s.srv.name, "program", s.proc.name, "pid", cmd.Process.Pid)
	go func() {
		defer close(s.done)
		s.exitErr = cmd.Wait()
		exited <- s
	}()
}

// end asks the process to stop, and kills it if it has not left after
// serviceStopPatience.
func (s *supervised) end() {
	cmd := s.cmd
	_ = cmd.Process.Signal(syscall.SIGTERM)
	time.AfterFunc(serviceStopPatience, func() { _ = cmd.Process.Kill() })
}

// stopServices ends the services: each is asked to stop, and is killed if
// it has not left after serviceStopPatience.
func (a *agent) stopServices(order []*supervised) {
	for _, s := range order {
		if s.cmd != nil {
			s.end()
		}
	}
	deadline := time.Now().Add(serviceStopPatience)
	for _, s := range order {
		if s.cmd == nil {
			continue
		}
		select {
		case <-s.done:
		case <-time.After(time.Until(deadline)):
			_ = s.cmd.Process.Kill()
			<-s.done
		}
	}
}

// lineWriter prefixes each line written through it, so a service's output
// can be told from the agent's own.
type lineWriter struct {
	mu     sync.Mutex
	w      io.Writer
	prefix string
	fresh  bool // nothing written on the current line yet
}

func (lw *lineWriter) Write(p []byte) (int, error) {
	sent := len(p)
	var out bytes.Buffer
	lw.mu.Lock()
	defer lw.mu.Unlock()
	for len(p) > 0 {
		if lw.fresh {
			out.WriteString(lw.prefix)
			lw.fresh = false
		}
		if i := bytes.IndexByte(p, '\n'); i >= 0 {
			out.Write(p[:i+1])
			p, lw.fresh = p[i+1:], true
		} else {
			out.Write(p)
			p = nil
		}
	}
	_, err := lw.w.Write(out.Bytes())
	if err != nil {
		return 0, err
	}
	return sent, nil
}

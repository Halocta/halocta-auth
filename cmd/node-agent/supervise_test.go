package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestSupervise: a service the agent runs is started again when it dies,
// and is ended — not left behind — when the agent stops.
func TestSupervise(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("needs /bin/sh")
	}
	dir := t.TempDir()
	pids := filepath.Join(dir, "pids")
	// A stand-in service: it notes its process id, then stays until it is
	// ended.
	saved := protocolServices
	protocolServices = map[string]protocolService{
		"fake": {name: "fake", engine: "sh", procs: []serviceProc{{name: "sh", args: func(*agent) []string {
			return []string{"-c", "echo $$ >> " + pids + "; exec sleep 60"}
		}}}},
	}
	t.Cleanup(func() { protocolServices = saved })

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	a := &agent{listen: "127.0.0.1:8482", spoolDir: dir, log: logger, now: time.Now}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- a.supervise(ctx, []string{"fake", "not-a-service"}) }()

	first := servicePID(t, pids, 1)
	if err := syscall.Kill(first, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	second := servicePID(t, pids, 2)
	if second == first {
		t.Fatalf("the service was not started again: pid %d", second)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("supervise = %v", err)
		}
	case <-time.After(serviceStopPatience + 10*time.Second):
		t.Fatal("supervise did not return after it was stopped")
	}
	// The service it ran is gone with it.
	for start := time.Now(); ; {
		if err := syscall.Kill(second, 0); err != nil {
			break
		}
		if time.Since(start) > 5*time.Second {
			t.Fatalf("the service (pid %d) was left running", second)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// servicePID waits for the n-th service to have noted its process id.
func servicePID(t *testing.T, file string, n int) int {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		raw, _ := os.ReadFile(file)
		lines := strings.Fields(string(raw))
		if len(lines) >= n {
			pid, err := strconv.Atoi(lines[n-1])
			if err != nil {
				t.Fatalf("pid %q: %v", lines[n-1], err)
			}
			return pid
		}
		if time.Now().After(deadline) {
			t.Fatalf("service %d did not start; output so far: %q", n, raw)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// TestSuperviseMissingProgram: a service whose program cannot be found is
// an error, and it ends any service it had already started.
func TestSuperviseMissingProgram(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("needs /bin/sh")
	}
	saved := protocolServices
	protocolServices = map[string]protocolService{
		"runs": {name: "runs", engine: "sh", procs: []serviceProc{{name: "sh", args: func(*agent) []string {
			return []string{"-c", "exec sleep 60"}
		}}}},
		"missing": {name: "missing", engine: "halocta-no-such-program", procs: []serviceProc{{name: "halocta-no-such-program", args: func(*agent) []string { return nil }}}},
	}
	t.Cleanup(func() { protocolServices = saved })

	a := &agent{log: slog.New(slog.NewTextHandler(io.Discard, nil)), now: time.Now}
	err := a.supervise(context.Background(), []string{"runs", "missing"})
	if err == nil || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("supervise = %v, want an error about the missing program", err)
	}
	if left := childrenRunning("sleep 60"); len(left) > 0 {
		t.Errorf("the service that had started was left behind: pids %v", left)
	}
}

// childrenRunning are the test process's children whose command line
// holds needle.
func childrenRunning(needle string) []int {
	me := strconv.Itoa(os.Getpid())
	var out []int
	entries, _ := os.ReadDir("/proc")
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == os.Getpid() {
			continue
		}
		stat, _ := os.ReadFile(filepath.Join("/proc", e.Name(), "stat"))
		fields := strings.Fields(string(stat))
		if len(fields) < 4 || fields[3] != me {
			continue
		}
		if cmd, _ := os.ReadFile(filepath.Join("/proc", e.Name(), "cmdline")); strings.Contains(string(cmd), needle) {
			out = append(out, pid)
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	}
	return out
}

func TestLineWriter(t *testing.T) {
	var out bytes.Buffer
	lw := &lineWriter{w: &out, prefix: "tacacsd: ", fresh: true}
	for _, part := range []string{"one\ntw", "o\n", "three", "\nfour\n"} {
		if n, err := lw.Write([]byte(part)); err != nil || n != len(part) {
			t.Fatalf("write %q = %d, %v", part, n, err)
		}
	}
	want := "tacacsd: one\ntacacsd: two\ntacacsd: three\ntacacsd: four\n"
	if out.String() != want {
		t.Errorf("got %q, want %q", out.String(), want)
	}
}

// dhcp-sensor reports normalized DHCPv4 client observations from a site node.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"halocta/internal/dhcpprofile"
)

func main() {
	config := flag.String("config", "", "node-local DHCP sensor JSON configuration")
	root := flag.String("spool", "/var/lib/halocta/spool", "node event spool root")
	check := flag.Bool("check", false, "validate configuration and exit")
	ready := flag.String("ready-file", "", "mark ready when the queue and every input have opened")
	flag.Parse()
	run := func() error {
		if *config == "" || flag.NArg() != 0 {
			return fmt.Errorf("usage: dhcp-sensor -config FILE [-check] [-spool DIR] [-ready-file FILE]")
		}
		f, err := os.Open(*config)
		if err != nil {
			return err
		}
		cfg, err := dhcpprofile.ReadConfig(f)
		_ = f.Close()
		if err != nil {
			return err
		}
		if *check {
			return nil
		}
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		return dhcpprofile.Run(ctx, cfg, *root, *ready)
	}
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "dhcp-sensor:", err)
		os.Exit(1)
	}
}

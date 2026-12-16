//go:build !linux

package main

import (
	"errors"
	"os"
	"os/exec"
)

func guardDHCPChild(cmd *exec.Cmd) {}

func lockDHCP(string) (*os.File, error) { return nil, errors.New("DHCP site runtime requires Linux") }

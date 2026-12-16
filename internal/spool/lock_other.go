//go:build !unix

package spool

import "os"

// lockQueue does not lock on this platform.
func lockQueue(string) (*os.File, error) { return nil, nil }

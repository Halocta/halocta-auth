//go:build !linux

package main

// diskUsed is not read off this platform's filesystem: -1 says unknown.
func diskUsed(string) int { return -1 }

// halocta-hash prints an argon2id PHC hash of the password read from stdin (or
// the first argument), for pasting into a JSON configuration file.
//
//	echo -n secret | go run ./cmd/halocta-hash
package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"halocta/internal/identity"
)

func main() {
	flag.Parse()
	var password string
	if flag.NArg() > 0 {
		password = flag.Arg(0)
	} else {
		raw, err := io.ReadAll(os.Stdin)
		if err != nil {
			fmt.Fprintln(os.Stderr, "halocta-hash: read stdin:", err)
			os.Exit(1)
		}
		password = string(raw[:len(raw)-1]) // strip trailing newline
	}
	if password == "" {
		fmt.Fprintln(os.Stderr, "halocta-hash: empty password")
		os.Exit(1)
	}
	hash, err := identity.Hash(password)
	if err != nil {
		fmt.Fprintln(os.Stderr, "halocta-hash:", err)
		os.Exit(1)
	}
	fmt.Println(hash)
}

package tacacs

import "strings"

// AVPair is one TACACS+ argument, canonically "name=value". Arguments travel
// NUL-terminated on the wire and are order-sensitive (command arguments like
// cmd/cmdarg-1/cmdarg-2 rely on it), so they are carried as slices, never
// maps.
type AVPair struct {
	Name  string
	Value string
}

// String renders the pair back to wire form.
func (p AVPair) String() string { return p.Name + "=" + p.Value }

// ParseAVPair parses one "name=value" argument. ok is false for malformed
// entries.
func ParseAVPair(s string) (AVPair, bool) {
	name, value, ok := strings.Cut(s, "=")
	if !ok || name == "" {
		return AVPair{}, false
	}
	return AVPair{Name: name, Value: value}, true
}

// ParseAVPairs converts raw argument strings, skipping malformed entries.
func ParseAVPairs(raw []string) []AVPair {
	pairs := make([]AVPair, 0, len(raw))
	for _, s := range raw {
		if p, ok := ParseAVPair(s); ok {
			pairs = append(pairs, p)
		}
	}
	return pairs
}

// Get returns the value of the first pair with the given name.
func Get(pairs []AVPair, name string) (string, bool) {
	for _, p := range pairs {
		if p.Name == name {
			return p.Value, true
		}
	}
	return "", false
}

// GetAll returns every value carried for name, in wire order.
func GetAll(pairs []AVPair, name string) []string {
	var out []string
	for _, p := range pairs {
		if p.Name == name {
			out = append(out, p.Value)
		}
	}
	return out
}

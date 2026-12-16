package main

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"

	"halocta/internal/model"
)

var vlanID = regexp.MustCompile(`\bVID:\s+(\d+)\b`)

func interfaceVLAN(dir, name string) *int {
	raw, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return nil
	}
	match := vlanID.FindSubmatch(raw)
	if len(match) != 2 {
		return nil
	}
	id, err := strconv.Atoi(string(match[1]))
	if err != nil || id < 0 || id > 4094 {
		return nil
	}
	return &id
}

func networkInterfaces() (*[]model.NodeNetworkInterface, bool) {
	links, err := net.Interfaces()
	if err != nil {
		return nil, false
	}
	result, truncated := describeInterfaces(links, (*net.Interface).Addrs, "/proc/net/vlan")
	return &result, truncated
}

func describeInterfaces(links []net.Interface, addresses func(*net.Interface) ([]net.Addr, error), vlanDir string) ([]model.NodeNetworkInterface, bool) {
	result := make([]model.NodeNetworkInterface, 0, min(len(links), model.MaxNodeNetworkInterfaces))
	truncated := false
	for i := range links {
		link := &links[i]
		if link.Flags&net.FlagLoopback != 0 || !model.ValidNodeInterfaceName(link.Name) {
			continue
		}
		if len(result) == model.MaxNodeNetworkInterfaces {
			truncated = true
			break
		}
		entry := model.NodeNetworkInterface{
			Name: link.Name, Up: link.Flags&net.FlagUp != 0, VLAN: interfaceVLAN(vlanDir, link.Name),
		}
		addrs, err := addresses(link)
		if err != nil {
			// A link can be removed between the enumeration and its address query.
			continue
		}
		for _, addr := range addrs {
			prefix, err := netip.ParsePrefix(addr.String())
			if err != nil || !prefix.Addr().Is4() {
				continue
			}
			if len(entry.IPv4) == model.MaxNodeInterfaceIPv4 {
				truncated = true
				break
			}
			entry.IPv4 = append(entry.IPv4, prefix.String())
		}
		slices.Sort(entry.IPv4)
		result = append(result, entry)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Name < result[j].Name })
	return result, truncated
}

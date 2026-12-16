// Package oui reads IEEE MAC assignments for management-plane display.
package oui

import (
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

type source struct {
	registry, path string
	digits         int
}

var sources = []source{
	{"MA-L", "oui/oui.csv", 6}, {"MA-M", "oui28/mam.csv", 7}, {"MA-S", "oui36/oui36.csv", 9}, {"IAB", "iab/iab.csv", 9},
}

type Dataset struct {
	Names map[string]string
	seen  map[string]bool
}

func (d *Dataset) Read(input io.Reader, expected string) error {
	if d.Names == nil {
		d.Names = make(map[string]string)
		d.seen = make(map[string]bool)
	}
	// Bound both HTTP downloads and file imports, including malformed CSV fields.
	limited := &io.LimitedReader{R: input, N: 16<<20 + 1}
	r := csv.NewReader(limited)
	header, err := r.Read()
	if err != nil || len(header) != 4 || strings.TrimPrefix(header[0], "\ufeff") != "Registry" || header[1] != "Assignment" || header[2] != "Organization Name" {
		return errors.New("请使用含 Registry、Assignment 和 Organization Name 表头的 IEEE CSV")
	}
	registry := ""
	for line := 2; ; line++ {
		row, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("CSV 第 %d 行格式错误", line)
		}
		if registry == "" {
			registry = row[0]
			if d.seen[registry] || (expected != "" && registry != expected) {
				return errors.New("登记类型重复或与来源不一致")
			}
		}
		prefix, name := strings.ToUpper(row[1]), strings.TrimSpace(row[2])
		ok := slices.ContainsFunc(sources, func(s source) bool { return s.registry == registry && len(prefix) == s.digits })
		if row[0] != registry || !ok || strings.Trim(prefix, "0123456789ABCDEF") != "" || name == "" || len(name) > 1024 || !utf8.ValidString(name) || strings.ContainsRune(name, 0) || line > 250000 {
			return fmt.Errorf("CSV 第 %d 行登记无效", line)
		}
		if old, exists := d.Names[prefix]; exists {
			names := strings.Split(old, " / ")
			if !slices.Contains(names, name) {
				if len(names) >= 16 {
					return errors.New("单个前缀登记的组织过多")
				}
				names = append(names, name)
				sort.Strings(names)
				d.Names[prefix] = strings.Join(names, " / ")
			}
		} else {
			d.Names[prefix] = name
		}
	}
	if limited.N == 0 || registry == "" {
		return errors.New("CSV 为空或超出 16 MiB")
	}
	d.seen[registry] = true
	return nil
}

func (d *Dataset) Complete() error {
	for _, s := range sources {
		if !d.seen[s.registry] {
			return fmt.Errorf("缺少 %s 登记文件", s.registry)
		}
	}
	return nil
}

func Download(ctx context.Context, client *http.Client) (map[string]string, error) {
	var d Dataset
	for _, s := range sources {
		req, err := http.NewRequestWithContext(ctx, "GET", "https://standards-oui.ieee.org/"+s.path, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "Halocta/1.0 (IEEE MAC assignment registry updater)")
		req.Header.Set("Accept", "text/csv, */*;q=0.1")
		res, err := client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("%s 下载失败: %w", s.registry, err)
		}
		if res.StatusCode != http.StatusOK {
			res.Body.Close()
			return nil, fmt.Errorf("%s 下载失败 (HTTP %d)", s.registry, res.StatusCode)
		}
		err = d.Read(res.Body, s.registry)
		res.Body.Close()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", s.registry, err)
		}
	}
	return d.Names, d.Complete()
}

type Match struct {
	Kind         string `json:"kind"`
	Prefix       string `json:"prefix,omitempty"`
	Organization string `json:"organization,omitempty"`
}

// Candidates expects a normalized six-octet MAC.
func Candidates(mac string) ([]string, string) {
	h, err := net.ParseMAC(mac)
	if err != nil || len(h) != 6 {
		return nil, "invalid"
	}
	if h[0]&1 != 0 {
		return nil, "multicast"
	}
	if h[0]&2 != 0 {
		return nil, "local"
	}
	s := strings.ToUpper(strings.ReplaceAll(h.String(), ":", ""))
	return []string{s[:9], s[:7], s[:6]}, "unknown"
}

type Status struct {
	Automatic bool       `json:"automatic"`
	Days      int        `json:"interval_days"`
	Next      *time.Time `json:"next_run"`
	Attempt   *time.Time `json:"last_attempt"`
	Success   *time.Time `json:"last_success"`
	Source    string     `json:"last_source"`
	Error     string     `json:"last_error"`
	Entries   int        `json:"entries"`
}

var ErrBusy = errors.New("另一个更新正在进行")
var ErrNotDue = errors.New("自动更新尚未到期")

type Loader func(context.Context) (map[string]string, error)

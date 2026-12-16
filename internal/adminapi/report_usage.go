package adminapi

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"halocta/internal/store"
)

func (s *Server) handleUsage(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := store.UsageFilter{Scenario: q.Get("scenario"), Policy: q.Get("policy"), Page: 1, Until: time.Now().UTC()}
	switch f.Scenario {
	case "vpn", "vpn-ssl", "vpn-ikev1", "vpn-ikev2", "vpn-l2tp", "vpn-pptp", "dot1x", "test", "wireless", "wired", "management", "endpoint", "portal", "other", "policy":
	default:
		writeErr(w, 400, "unknown access scenario")
		return
	}
	days, err := strconv.Atoi(q.Get("days"))
	if err != nil || (days != 1 && days != 7 && days != 30 && days != 90) {
		writeErr(w, 400, "invalid reporting period")
		return
	}
	if q.Has("until") {
		f.Until, err = time.Parse(time.RFC3339Nano, q.Get("until"))
		if err != nil {
			writeErr(w, 400, "invalid report end")
			return
		}
	}
	f.From = f.Until.Add(-time.Duration(days) * 24 * time.Hour)
	if q.Has("site") {
		site := q.Get("site")
		f.Site = &site
	}
	if q.Has("page") {
		f.Page, err = strconv.Atoi(q.Get("page"))
		if err != nil || f.Page < 1 || f.Page > 10000000 {
			writeErr(w, 400, "invalid page")
			return
		}
	}
	db, ok := s.Store.(interface {
		UsageReport(context.Context, store.UsageFilter) (json.RawMessage, error)
		ExportUsage(context.Context, store.UsageFilter, func(string, string, int, int, time.Time, time.Time) error) error
	})
	if !ok {
		writeErr(w, 501, "usage reports unavailable")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if q.Get("format") == "csv" {
		name := "halocta-" + f.Scenario + "-" + f.Until.UTC().Format("2006-01-02") + ".csv"
		reportCSV(w, r, name, []string{"period_start_utc", "period_end_utc", "scenario", "policy_filter", "site_filter", "identity_source", "account", "successful_authentications", "named_sites", "first_seen_utc", "last_seen_utc"}, func(write func([]string) error) error {
			return db.ExportUsage(r.Context(), f, func(account, source string, count, sites int, first, last time.Time) error {
				site := "(all)"
				if f.Site != nil {
					site = *f.Site
				}
				return write([]string{f.From.UTC().Format(time.RFC3339Nano), f.Until.UTC().Format(time.RFC3339Nano), f.Scenario, f.Policy, site, source, account, strconv.Itoa(count), strconv.Itoa(sites), first.UTC().Format(time.RFC3339Nano), last.UTC().Format(time.RFC3339Nano)})
			})
		})
		return
	}
	report, err := db.UsageReport(r.Context(), f)
	if err != nil {
		writeErr(w, 500, "usage report failed")
		return
	}
	writeJSON(w, 200, report)
}

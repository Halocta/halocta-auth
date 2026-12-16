package adminapi

import (
	"context"
	"encoding/csv"
	"net/http"
	"os"
	"strings"
	"time"

	"halocta/internal/store"
)

func (s *Server) exportReview(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	from, e1 := time.Parse(time.RFC3339Nano, q.Get("from"))
	until, e2 := time.Parse(time.RFC3339Nano, q.Get("until"))
	if e1 != nil || e2 != nil || !until.After(from) || until.Sub(from) > 90*24*time.Hour {
		writeErr(w, 400, "invalid reporting period (maximum 90 days)")
		return
	}
	db, ok := s.Store.(interface {
		ExportReview(context.Context, time.Time, time.Time, func(string, store.ReviewEvent) error) error
	})
	if !ok {
		writeErr(w, 501, "reports not available")
		return
	}
	name := "halocta-access-review-" + until.UTC().Format("2006-01-02") + ".csv"
	reportCSV(w, r, name, []string{"period_start_utc", "period_end_utc", "review_area", "event_time_utc", "account", "protocol", "site", "object", "outcome_or_action", "policy_or_reason"}, func(write func([]string) error) error {
		return db.ExportReview(r.Context(), from, until, func(k string, e store.ReviewEvent) error {
			return write([]string{from.UTC().Format(time.RFC3339Nano), until.UTC().Format(time.RFC3339Nano), k, e.Time.UTC().Format(time.RFC3339Nano), e.Actor, e.Protocol, e.Site, e.Object, e.Outcome, e.Reason})
		})
	})
}

func reportCSV(w http.ResponseWriter, r *http.Request, name string, header []string, generate func(func([]string) error) error) {
	file, err := os.CreateTemp("", "halocta-review-*.csv")
	if err != nil {
		writeErr(w, 500, "cannot create export")
		return
	}
	defer os.Remove(file.Name())
	defer file.Close()
	_, err = file.WriteString("\uFEFF")
	cw := csv.NewWriter(file)
	if err == nil {
		err = cw.Write(header)
	}
	if err == nil {
		err = generate(func(row []string) error {
			for i, v := range row {
				trimmed := strings.TrimSpace(v)
				if len(trimmed) > 0 && strings.ContainsRune("=+-@", rune(trimmed[0])) {
					row[i] = "'" + v
				}
			}
			return cw.Write(row)
		})
	}
	cw.Flush()
	if err != nil || cw.Error() != nil {
		writeErr(w, 500, "cannot complete report export")
		return
	}
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	http.ServeContent(w, r, name, time.Time{}, file)
}

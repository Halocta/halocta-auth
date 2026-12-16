package adminapi

import (
	"context"
	"encoding/csv"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"

	"halocta/internal/model"
	"halocta/internal/store"
)

func parseAPCSV(text string) ([]model.AccessPoint, error) {
	r := csv.NewReader(strings.NewReader(strings.TrimPrefix(text, "\ufeff")))
	h, err := r.Read()
	if err != nil || !slices.Equal(h, []string{"name", "controller", "site", "reported_name", "bssids"}) {
		return nil, fmt.Errorf("expected CSV header name,controller,site,reported_name,bssids")
	}
	var rows []model.AccessPoint
	for {
		fields, err := r.Read()
		if err == io.EOF {
			return rows, nil
		}
		if err != nil {
			return nil, err
		}
		a := model.AccessPoint{Name: fields[0], Controller: fields[1], Site: fields[2], ReportedName: fields[3], BSSIDs: strings.FieldsFunc(fields[4], func(r rune) bool { return r == ';' || r == ' ' })}
		rows = append(rows, a)
	}
}

func (s *Server) accessPoints(w http.ResponseWriter, r *http.Request) {
	if r.Method == "GET" {
		cfg, _, err := s.Store.LoadConfig(r.Context())
		if err != nil {
			writeErr(w, 500, "AP inventory unavailable")
			return
		}
		writeJSON(w, 200, map[string]any{"access_points": cfg.AccessPoints})
		return
	}
	st, ok := s.Store.(interface {
		ChangeAccessPoints(context.Context, string, string, []model.AccessPoint) error
	})
	if !ok {
		writeErr(w, 501, "AP inventory unavailable")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
	var rows []model.AccessPoint
	name := r.PathValue("name")
	switch {
	case r.Method == "DELETE":
	case r.Method == "POST" && r.URL.Path == "/v1/access-points/import":
		var body struct {
			CSV string `json:"csv"`
		}
		if err := decode(r, &body); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		var err error
		rows, err = parseAPCSV(body.CSV)
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		if len(rows) == 0 {
			writeErr(w, 400, "empty CSV")
			return
		}
	default:
		var a model.AccessPoint
		if err := decode(r, &a); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		if r.Method == "PUT" && name != a.Name {
			writeErr(w, 400, "AP name cannot change")
			return
		}
		rows = []model.AccessPoint{a}
	}
	if mapStoreErr(w, st.ChangeAccessPoints(r.Context(), r.Method, name, rows), "access point") {
		return
	}
	s.audit(r, "access_point."+strings.ToLower(r.Method), map[string]any{"name": name, "count": len(rows)})
	s.configChanged(r)
	writeJSON(w, 200, map[string]int{"saved": len(rows)})
}

func (s *Server) importAPCommandOutput(w http.ResponseWriter, r *http.Request) {
	st, ok := s.Store.(interface {
		ImportCommandAPs(context.Context, string, []store.APImportChange) (int, error)
	})
	if !ok {
		writeErr(w, 501, "AP inventory unavailable")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4<<20)
	var req struct {
		Controller string                 `json:"controller"`
		Changes    []store.APImportChange `json:"changes"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	count, err := st.ImportCommandAPs(r.Context(), req.Controller, req.Changes)
	if mapStoreErr(w, err, "access point") {
		return
	}
	if count > 0 {
		s.audit(r, "access_point.command_import", map[string]any{"controller": req.Controller, "count": count})
		s.configChanged(r)
	}
	writeJSON(w, 200, map[string]int{"saved": count})
}

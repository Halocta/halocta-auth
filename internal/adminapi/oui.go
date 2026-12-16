package adminapi

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"halocta/internal/model"
	"halocta/internal/oui"
	"halocta/internal/snapshot"
)

type ouiStore interface {
	OUIStatus(context.Context) (oui.Status, error)
	OUISchedule(context.Context, bool, int) error
	OUIRefresh(context.Context, string, oui.Loader) error
	OUIMatches(context.Context, []string) (map[string]oui.Match, error)
}

type ouiService struct {
	store  ouiStore
	client *http.Client
}

func (s *Server) registerOUI() {
	st, ok := s.Store.(ouiStore)
	if !ok {
		return
	}
	s.oui = &ouiService{st, &http.Client{Timeout: 40 * time.Second}}
	s.mux.HandleFunc("GET /v1/oui", s.auth(s.handleOUIStatus))
	s.mux.HandleFunc("GET /v1/oui/lookup", s.auth(s.handleOUILookup))
	s.mux.HandleFunc("PUT /v1/oui/schedule", s.auth(s.handleOUISchedule))
	s.mux.HandleFunc("POST /v1/oui/update", s.auth(s.handleOUIUpdate))
	s.mux.HandleFunc("POST /v1/oui/import", s.auth(s.handleOUIUpdate))
}

func (s *Server) StartOUIScheduler(ctx context.Context, proxy string) error {
	if s.oui == nil {
		return nil
	}
	if proxy != "" {
		u, err := url.Parse(proxy)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return errors.New("invalid OUI proxy URL")
		}
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.Proxy = http.ProxyURL(u)
		s.oui.client.Transport = transport
	}
	go func() {
		tick := time.NewTicker(time.Minute)
		defer tick.Stop()
		for {
			err := s.oui.runDue(ctx)
			if err != nil && ctx.Err() == nil {
				s.Log.Warn("OUI automatic update", "err", err)
			}
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}()
	return nil
}

func (o *ouiService) runDue(ctx context.Context) error {
	status, err := o.store.OUIStatus(ctx)
	if err != nil {
		return err
	}
	if !status.Automatic || status.Next == nil || time.Now().Before(*status.Next) {
		return nil
	}
	err = o.store.OUIRefresh(ctx, "automatic", o.download)
	if errors.Is(err, oui.ErrBusy) || errors.Is(err, oui.ErrNotDue) {
		return nil
	}
	return err
}
func (o *ouiService) download(ctx context.Context) (map[string]string, error) {
	return oui.Download(ctx, o.client)
}

func (s *Server) handleOUIStatus(w http.ResponseWriter, r *http.Request) {
	status, err := s.oui.store.OUIStatus(r.Context())
	if err != nil {
		writeErr(w, 500, "cannot read OUI update status")
		return
	}
	writeJSON(w, 200, status)
}

func (s *Server) handleOUISchedule(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Automatic *bool `json:"automatic"`
		Days      int   `json:"interval_days"`
	}
	if decode(r, &req) != nil || req.Automatic == nil || (req.Days != 1 && req.Days != 7 && req.Days != 30) {
		writeErr(w, 400, "choose a 1, 7 or 30 day interval")
		return
	}
	if err := s.oui.store.OUISchedule(r.Context(), *req.Automatic, req.Days); err != nil {
		writeErr(w, 500, "cannot save schedule")
		return
	}
	s.audit(r, "oui.schedule", map[string]any{"automatic": *req.Automatic, "interval_days": req.Days})
	s.handleOUIStatus(w, r)
}

func (s *Server) handleOUILookup(w http.ResponseWriter, r *http.Request) {
	mac := snapshot.NormalizeMAC(r.URL.Query().Get("mac"))
	if !snapshot.IsMAC(mac) {
		writeErr(w, 400, "请输入完整的 48 位 MAC 地址")
		return
	}
	matches, err := s.oui.store.OUIMatches(r.Context(), []string{mac})
	if err != nil {
		writeErr(w, 500, "lookup failed")
		return
	}
	writeJSON(w, 200, matches[mac])
}

func readOUIUpload(r *http.Request) (map[string]string, error) {
	multipart, err := r.MultipartReader()
	if err != nil {
		return nil, errors.New("请上传 IEEE CSV 文件")
	}
	var data oui.Dataset
	for {
		part, err := multipart.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("读取上传文件失败: %w", err)
		}
		if part.FormName() != "files" || part.FileName() == "" {
			return nil, errors.New("请通过 files 字段上传 CSV")
		}
		if err = data.Read(part, ""); err != nil {
			return nil, err
		}
		part.Close()
	}
	return data.Names, data.Complete()
}

func (s *Server) handleOUIUpdate(w http.ResponseWriter, r *http.Request) {
	source := "manual"
	loader := s.oui.download
	if r.URL.Path == "/v1/oui/import" {
		source = "import"
		r.Body = http.MaxBytesReader(w, r.Body, 64<<20)
		loader = func(context.Context) (map[string]string, error) { return readOUIUpload(r) }
	}
	err := s.oui.store.OUIRefresh(r.Context(), source, loader)
	if err != nil {
		if errors.Is(err, oui.ErrBusy) {
			writeErr(w, 409, err.Error())
			return
		}
		code := http.StatusBadGateway
		if source == "import" {
			code = http.StatusBadRequest
		}
		writeErr(w, code, err.Error())
		return
	}
	s.audit(r, "oui."+source, nil)
	s.handleOUIStatus(w, r)
}

type endpointView struct {
	model.Endpoint
	Vendor oui.Match `json:"vendor"`
}

// Enrich only the current page, with the OUI registry of the instance that
// owns the records. A missing registry must not hide authentication history.
func (s *Server) enrichRadiusEndpoints(ctx context.Context, endpoints []*model.RadiusEndpointInfo) {
	registry, ok := s.Store.(ouiStore)
	if !ok {
		return
	}
	var macs []string
	for _, e := range endpoints {
		if e != nil && e.MAC != "" {
			macs = append(macs, e.MAC)
		}
	}
	if len(macs) == 0 {
		return
	}
	vendors, err := registry.OUIMatches(ctx, macs)
	if err != nil {
		return
	}
	for _, e := range endpoints {
		if e != nil {
			vendor := vendors[e.MAC]
			e.Manufacturer = vendor.Organization
			e.AddressKind = vendor.Kind
		}
	}
}

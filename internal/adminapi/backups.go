package adminapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"halocta/internal/model"
	"halocta/internal/store"
)

type configBackupDocument struct {
	Version    int64        `json:"config_version"`
	ExportedAt time.Time    `json:"exported_at"`
	Config     model.Config `json:"config"`
}

func (s *Server) exportDocument(ctx context.Context) (configBackupDocument, error) {
	load := s.Store.LoadConfig
	if exporter, ok := s.Store.(interface {
		LoadExportConfig(context.Context) (model.Config, int64, error)
	}); ok {
		load = exporter.LoadExportConfig
	}
	cfg, version, err := load(ctx)
	if err != nil {
		return configBackupDocument{}, err
	}
	cfg.MFARequirements()
	if cfg.Site != nil {
		site := *cfg.Site
		site.PortalPasses = nil
		cfg.Site = &site
	}
	return configBackupDocument{Version: version, ExportedAt: time.Now().UTC(), Config: cfg}, nil
}

type configBackupStore interface {
	SaveConfigBackup(context.Context, store.ConfigBackup, []byte) (store.ConfigBackup, error)
	ListConfigBackups(context.Context) ([]store.ConfigBackup, error)
	ConfigBackupFile(context.Context, int64) ([]byte, error)
}

func (s *Server) backups(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !certAdmin(r) {
		writeErr(w, http.StatusForbidden, "需要管理员权限")
		return
	}
	st, ok := s.Store.(configBackupStore)
	if !ok {
		writeErr(w, 503, "配置备份存储不可用")
		return
	}
	ctx := r.Context()
	if raw := r.PathValue("id"); raw != "" {
		id, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || id <= 0 {
			writeErr(w, 400, "无效的备份编号")
			return
		}
		document, err := st.ConfigBackupFile(ctx, id)
		if mapStoreErr(w, err, "backup") {
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="halocta-config-%d.json"`, id))
		w.Header().Set("Content-Length", strconv.Itoa(len(document)))
		s.audit(r, "backup.download", map[string]any{"id": id})
		_, _ = w.Write(document)
		return
	}
	if r.Method == http.MethodGet {
		rows, err := st.ListConfigBackups(ctx)
		if mapStoreErr(w, err, "backup") {
			return
		}
		writeJSON(w, 200, map[string]any{"backups": rows})
		return
	}
	doc, err := s.exportDocument(ctx)
	if err != nil {
		writeErr(w, 500, "读取认证配置失败")
		return
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		writeErr(w, 500, "生成备份文件失败")
		return
	}
	backup, err := st.SaveConfigBackup(ctx, store.ConfigBackup{CreatedAt: doc.ExportedAt, CreatedBy: currentUser(r), Version: doc.Version}, data)
	if mapStoreErr(w, err, "backup") {
		return
	}
	s.audit(r, "backup.create", map[string]any{"id": backup.ID, "version": backup.Version, "size": backup.Size})
	writeJSON(w, 201, backup)
}

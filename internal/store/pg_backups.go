package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

type ConfigBackup struct {
	ID        int64     `json:"id"`
	CreatedAt time.Time `json:"created_at"`
	CreatedBy string    `json:"created_by"`
	Version   int64     `json:"config_version"`
	Size      int       `json:"size"`
}

func (p *PG) SaveConfigBackup(ctx context.Context, backup ConfigBackup, document []byte) (ConfigBackup, error) {
	err := p.pool.QueryRow(ctx, `INSERT INTO config_backups (created_at,created_by,config_version,document,document_size) VALUES ($1,$2,$3,halocta_write_backup($4),octet_length($4::bytea)) RETURNING id`, backup.CreatedAt, backup.CreatedBy, backup.Version, document).Scan(&backup.ID)
	backup.Size = len(document)
	return backup, err
}

func (p *PG) ListConfigBackups(ctx context.Context) ([]ConfigBackup, error) {
	rows, err := p.pool.Query(ctx, `SELECT id,created_at,created_by,config_version,coalesce(document_size,octet_length(document)) FROM config_backups ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[ConfigBackup])
}

func (p *PG) ConfigBackupFile(ctx context.Context, id int64) ([]byte, error) {
	var data []byte
	err := p.pool.QueryRow(ctx, `SELECT halocta_read_backup(document) FROM config_backups WHERE id=$1`, id).Scan(&data)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return data, err
}

// ProtectBackupFile uses the installation's storage adapter for scheduled
// files too. Standalone development databases keep their original JSON format.
func (p *PG) ProtectBackupFile(ctx context.Context, document []byte) ([]byte, error) {
	var data []byte
	err := p.pool.QueryRow(ctx, "SELECT public.halocta_write_backup($1)", document).Scan(&data)
	return data, err
}

func (p *PG) OpenBackupFile(ctx context.Context, envelope []byte) ([]byte, error) {
	if !bytes.HasPrefix(envelope, []byte("HCB1")) {
		return nil, errors.New("unknown backup file format")
	}
	var data []byte
	err := p.pool.QueryRow(ctx, "SELECT public.halocta_read_backup($1)", envelope).Scan(&data)
	if err == nil && !json.Valid(data) {
		return nil, errors.New("invalid decrypted backup")
	}
	return data, err
}

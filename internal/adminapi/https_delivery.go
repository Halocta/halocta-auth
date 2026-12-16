package adminapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"

	"halocta/internal/store"
)

// HTTPSDelivery is invoked only by the local administrator through the management
// process's command-line interface. Service keys are never exposed by HTTP.
func HTTPSDelivery(ctx context.Context, db *store.PG, pass string, input io.Reader, output io.Writer) error {
	var req struct {
		Mode, Service, Node, VerifyName, Observed, Result, Subject, Issuer string
		Port                                                               int
		Generation                                                         int64
		Expires                                                            *time.Time
		AttemptedGeneration                                                int64
		FailureCode                                                        string
	}
	if err := json.NewDecoder(io.LimitReader(input, 4096)).Decode(&req); err != nil {
		return err
	}
	if req.Service == "" || req.Node == "" || req.VerifyName == "" {
		return errors.New("missing local HTTPS target")
	}
	switch req.Mode {
	case "report":
		switch req.FailureCode {
		case "", "verify_chain", "verify_key", "identity", "reload", "handshake", "stale_version", "delivery":
		default:
			return errors.New("unknown HTTPS delivery failure")
		}
		if req.AttemptedGeneration < 0 || (req.FailureCode != "" && req.Result != "failed") {
			return errors.New("invalid HTTPS delivery report")
		}
		return db.HTTPSReportResult(ctx, req.Service, req.Node, req.VerifyName, req.Generation, req.Observed, req.Result, req.Expires, req.Subject, req.Issuer, req.Port, req.AttemptedGeneration, req.FailureCode)
	case "plan":
		plan, err := db.HTTPSPlan(ctx, req.Service, req.Node, req.VerifyName, req.Generation)
		if err != nil {
			return err
		}
		if plan.KeyBlob != "" {
			if pass == "" || !strings.HasPrefix(plan.KeyBlob, "ENC1:") {
				return errors.New("protected service key required")
			}
			plan.Key, err = decryptKey(pass, plan.KeyBlob)
			if err != nil {
				return err
			}
		}
		return json.NewEncoder(output).Encode(plan)
	default:
		return errors.New("unknown HTTPS delivery operation")
	}
}

package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"halocta/internal/model"
)

type WirelessLeases interface {
	WirelessLease(context.Context, model.WirelessLeaseRequest) (model.WirelessLeaseResult, error)
}

type NodeWirelessLeases string

func (url NodeWirelessLeases) WirelessLease(ctx context.Context, r model.WirelessLeaseRequest) (model.WirelessLeaseResult, error) {
	var result model.WirelessLeaseResult
	data, err := json.Marshal(r)
	if err != nil {
		return result, err
	}
	ctx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, string(url), bytes.NewReader(data))
	if err != nil {
		return result, err
	}
	resp, err := http.DefaultClient.Do(request)
	if err != nil {
		return result, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return result, fmt.Errorf("quota service HTTP %d", resp.StatusCode)
	}
	err = json.NewDecoder(resp.Body).Decode(&result)
	return result, err
}

// Limit the lifetime on the NAS as well as in the quota store. A client
// without a usable accounting Stop can still release its place on expiry.
func (d Deps) reserveStation(ctx context.Context, source, account string, limit int, expiresAt *time.Time, reply authResponse) error {
	if d.requestEndpoint == nil || d.requestEndpoint.MAC == "" {
		return errors.New("wireless quota requires Calling-Station-Id")
	}
	if d.Wireless == nil {
		return errors.New("wireless quota service unavailable")
	}
	hasTerminationAction := false
	seconds := model.WirelessLeaseSeconds
	if expiresAt != nil {
		seconds = min(seconds, accountSecondsRemaining(*expiresAt))
		if seconds == 0 {
			return errors.New("account expired")
		}
	}
	for k := range reply {
		if strings.EqualFold(k, "Termination-Action") {
			hasTerminationAction = true
		}
		if strings.EqualFold(k, "Chargeable-User-Identity") {
			return errors.New("wireless quota requires an available Chargeable-User-Identity attribute")
		}
	}
	seconds, ok := takeSessionTimeout(reply, seconds)
	if !ok || seconds < 1 {
		return errors.New("invalid Session-Timeout for wireless quota")
	}
	res, err := d.Wireless.WirelessLease(ctx, model.WirelessLeaseRequest{Source: source, Account: account, MAC: d.requestEndpoint.MAC, Limit: limit, Seconds: seconds})
	if err != nil {
		return errors.New("wireless quota service unavailable")
	}
	if !res.Allowed {
		return errors.New("wireless device limit reached")
	}
	if res.Token == "" {
		return errors.New("wireless quota reservation unavailable")
	}
	reply["Session-Timeout"] = strconv.Itoa(seconds)
	// Ask 802.1X authenticators to reauthenticate when the lease expires.
	if !hasTerminationAction {
		reply["Termination-Action"] = "RADIUS-Request"
	}
	reply["Chargeable-User-Identity"] = "0x" + hex.EncodeToString([]byte("halocta-wifi:"+res.Token))
	return nil
}

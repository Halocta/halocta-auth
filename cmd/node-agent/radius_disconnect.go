package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"halocta/internal/coa"
	"halocta/internal/model"
	snapshotpkg "halocta/internal/snapshot"
)

func (a *agent) runRadiusCommands(ctx context.Context) {
	var claim []byte
	for ctx.Err() == nil {
		if claim == nil {
			var nonce [16]byte
			if _, err := rand.Read(nonce[:]); err != nil {
				a.log.Error("could not generate RADIUS command claim", "err", err)
				return
			}
			claim, _ = json.Marshal(map[string]string{"claim": hex.EncodeToString(nonce[:])})
		}
		began := time.Now()
		raw, err := a.post(ctx, a.client, "/v1/node/commands/next", "", claim)
		if err == nil && len(raw) != 0 {
			var command coa.Command
			if json.Unmarshal(raw, &command) == nil && command.ID > 0 {
				a.respondRadiusDisconnect(ctx, command)
				claim = nil
				continue
			}
		}
		if err == nil && len(raw) == 0 {
			claim = nil
		}
		if (err != nil || time.Since(began) < time.Second) && !sleepContext(ctx, 3*time.Second) {
			return
		}
	}
}

func (a *agent) respondRadiusDisconnect(ctx context.Context, command coa.Command) {
	result := coa.Result{Status: "acked"}
	if err := a.disconnectRadius(command); err != nil {
		result = coa.Result{Status: "failed", Error: err.Error()}
	}
	body, _ := json.Marshal(result)
	path := "/v1/node/commands/" + strconv.FormatInt(command.ID, 10) + "/result"
	for range 3 {
		_, err := a.post(ctx, a.client, path, "", body)
		if err == nil {
			return
		}
		if e := refused(err); (e != nil && e.code >= 400 && e.code < 500) || !sleepContext(ctx, time.Second) {
			break
		}
	}
	a.log.Warn("could not report RADIUS disconnect result", "id", command.ID, "result", result.Status)
}

func (a *agent) disconnectRadius(command coa.Command) error {
	if !time.Now().Before(command.ExpiresAt) {
		return errors.New("disconnect command expired")
	}
	ip, err := netip.ParseAddr(command.NAS)
	if err != nil || ip.IsUnspecified() || ip.IsMulticast() {
		return errors.New("invalid NAS address")
	}
	raw, err := os.ReadFile(filepath.Join(a.stateDir, snapshotFile))
	if err != nil {
		return errors.New("no local device configuration")
	}
	var envelope snapshotEnvelope
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return errors.New("invalid local device configuration")
	}
	var devices []model.Device
	for _, device := range envelope.Config.Devices {
		if device.RadiusSecret != "" {
			devices = append(devices, device)
		}
	}
	snap, err := snapshotpkg.Build(envelope.Version, model.Config{Devices: devices})
	if err != nil {
		return errors.New("invalid local device configuration")
	}
	// The entry the NAS address is in carries that address's RADIUS key.
	_, device, ok := snap.DeviceByIP(command.NAS)
	if !ok {
		return errors.New("no RADIUS device matches the NAS address in the local configuration")
	}
	return coa.Disconnect(command.NAS, device.RadiusSecret, command.Username, command.SessionID)
}

package adminapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"halocta/internal/compliance"
	"halocta/internal/devmgmt"
	"halocta/internal/freeradius"
	"halocta/internal/model"
	"halocta/internal/store"
)

// ── devices ──

func (s *Server) handleDeviceList(w http.ResponseWriter, r *http.Request) {
	cfg, _, err := s.Store.LoadConfig(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "config load failed")
		return
	}
	// Enrich each device with authentication-derived state (newest event,
	// 24h volume) matched by the device's address range.
	auth := map[string]store.DeviceAuth{}
	if agg, ok := s.Store.(interface {
		LookupDeviceAuth(ctx context.Context) (map[string]store.DeviceAuth, error)
	}); ok {
		if m, err := agg.LookupDeviceAuth(r.Context()); err == nil {
			auth = m
		}
	}
	// How each key stands, once the compliance module is on.
	stands := map[string]compliance.Status{}
	if policy, err := s.policy(r.Context()); err == nil && policy.Enabled {
		now := time.Now()
		for _, d := range cfg.Devices {
			stands[d.Name] = policy.Assess(now, d)
		}
	}
	out := make([]deviceView, len(cfg.Devices))
	for i, d := range cfg.Devices {
		v := viewOf(d)
		if stand, ok := stands[d.Name]; ok {
			v.Key = &stand
		}
		v.Status = "Inactive"
		prefix, perr := netip.ParsePrefix(d.IP)
		havePrefix := perr == nil
		if !havePrefix {
			if addr, aerr := netip.ParseAddr(d.IP); aerr == nil {
				prefix = netip.PrefixFrom(addr, addr.BitLen())
				havePrefix = true
			}
		}
		if havePrefix {
			for ip, a := range auth {
				addr, err := netip.ParseAddr(ip)
				if err != nil || !prefix.Contains(addr) {
					continue
				}
				if v.LastAuth == "" || a.LastTS.Format(time.RFC3339) > v.LastAuth {
					v.LastAuth = a.LastTS.Format(time.RFC3339)
					v.Status = "Active"
				}
				v.Auth24h += a.Count24h
			}
		}
		out[i] = v
	}
	writeJSON(w, http.StatusOK, map[string]any{"devices": out})
}

// deviceView is a device as the API returns it. Shared secrets are
// write-only: the response says whether one is set — so the edit form can
// leave the field blank to keep it — and never the value.
type deviceView struct {
	AddressDescription string   `json:"address_description,omitempty"`
	AuthProtocols      []string `json:"auth_protocols,omitempty"`
	ParentDevice       string   `json:"parent_device,omitempty"`
	VDOM               string   `json:"vdom,omitempty"`
	Site               string   `json:"site,omitempty"`
	Name               string   `json:"name"`
	IP                 string   `json:"ip"`
	Groups             []string `json:"groups,omitempty"`
	Vendor             string   `json:"vendor,omitempty"`
	RADIUSSet          bool     `json:"radius_secret_set"`
	TACACSSet          bool     `json:"tacacs_key_set"`
	LastAuth           string   `json:"last_auth,omitempty"` // RFC3339, empty = never
	Status             string   `json:"status"`              // Active | Inactive
	Auth24h            int      `json:"auth_24h"`
	// The TACACS+ key: when it was set ("" when that was not kept track
	// of), and a change under way — the key before the current one held
	// until when, the device seen with the new one when, the new one saved
	// in the device when, and why the last try to write it did not work.
	TACACSSetAt         string `json:"tacacs_key_set_at,omitempty"`
	TACACSPreviousHeld  bool   `json:"tacacs_key_previous_held"`
	TACACSPreviousUntil string `json:"tacacs_previous_until,omitempty"`
	TACACSSwitchedAt    string `json:"tacacs_switched_at,omitempty"`
	TACACSSavedAt       string `json:"tacacs_saved_at,omitempty"`
	TACACSTriedAt       string `json:"tacacs_tried_at,omitempty"`
	TACACSError         string `json:"tacacs_error,omitempty"`
	TACACSAttempts      int    `json:"tacacs_attempts,omitempty"`
	RADIUSSetAt         string `json:"radius_secret_set_at,omitempty"`
	// Management: how the platform logs in to the device when it can, and
	// the TACACS+ servers the device is configured with.
	Management *managementView `json:"management,omitempty"`
	// Key is how the TACACS+ key stands under the compliance module, when
	// that is switched on.
	Key *compliance.Status `json:"key,omitempty"`
}

// managementView is how the platform logs in to a device, without what is
// not the administrator's to read: whether a host key is on record, and
// its fingerprint.
type managementView struct {
	Address            string `json:"address,omitempty"`
	Port               int    `json:"port,omitempty"`
	Platform           string `json:"platform,omitempty"`
	Profile            string `json:"profile,omitempty"`
	HostKeySet         bool   `json:"host_key_set"`
	HostKeyFingerprint string `json:"host_key_fingerprint,omitempty"`
	// Servers are the TACACS+ servers the device is configured with, in
	// its order: the first is the one it goes to first, the rest its
	// backups. ServersKnown says whether the platform has read them.
	Servers      []serverView `json:"servers,omitempty"`
	ServersKnown bool         `json:"servers_known"`
}

// serverView is one TACACS+ server a device is configured with.
type serverView struct {
	Address string `json:"address"`
	// Ours: it is the platform's own, and holds the device's key.
	Ours bool `json:"ours"`
	// Marked: an administrator said whether it is the platform's. Entered:
	// an administrator entered it — the platform read the others off the
	// device. Neither: as the platform found it.
	Marked  bool `json:"marked,omitempty"`
	Entered bool `json:"entered,omitempty"`
}

func stamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Format(time.RFC3339)
}

func viewOf(d model.Device) deviceView {
	v := deviceView{
		AddressDescription: d.AddressDescription, AuthProtocols: d.AuthProtocols,
		ParentDevice: d.ParentDevice, VDOM: d.VDOM,
		Name: d.Name, Site: d.Site, IP: d.IP, Groups: d.Groups, Vendor: d.Vendor,
		RADIUSSet: d.RadiusSecret != "", TACACSSet: d.TacacsKey != "",
	}
	if d.TacacsKeyInfo != nil {
		v.TACACSSetAt = stamp(d.TacacsKeyInfo.SetAt)
		if r := d.TacacsKeyInfo.Rotation; r != nil {
			v.TACACSPreviousHeld = r.Previous != ""
			v.TACACSPreviousUntil, v.TACACSSwitchedAt = stamp(r.PreviousUntil), stamp(r.SwitchedAt)
			v.TACACSSavedAt, v.TACACSTriedAt = stamp(r.SavedAt), stamp(r.TriedAt)
			v.TACACSError, v.TACACSAttempts = r.Error, r.Attempts
		}
	}
	if d.RadiusSecretInfo != nil {
		v.RADIUSSetAt = stamp(d.RadiusSecretInfo.SetAt)
	}
	if d.Management != nil {
		v.Management = &managementView{
			Address: d.Management.Address, Port: d.Management.Port,
			Platform: d.Management.Platform, Profile: d.Management.Profile,
			HostKeySet: d.Management.HostKey != "", HostKeyFingerprint: devmgmt.Fingerprint(d.Management.HostKey),
			ServersKnown: d.Management.Servers != nil,
		}
		for _, s := range d.Management.Servers {
			v.Management.Servers = append(v.Management.Servers, serverView{Address: s.Address, Ours: s.Ours, Marked: s.Marked, Entered: s.Entered})
		}
	}
	return v
}

// deviceRequest is a device as an administrator sends it. The secrets are
// write-only: one left out — or sent blank, as a form that shows none of
// it does — keeps the one the device has.
type deviceRequest struct {
	AddressDescription *string  `json:"address_description"`
	AuthProtocols      []string `json:"auth_protocols"`
	ParentDevice       *string  `json:"parent_device"`
	VDOM               *string  `json:"vdom"`
	Site               *string  `json:"site"`
	Name               string   `json:"name"`
	IP                 string   `json:"ip"`
	Groups             []string `json:"groups"`
	Vendor             string   `json:"vendor"`
	RadiusSecret       string   `json:"radius_secret"`
	TacacsKey          string   `json:"tacacs_key"`
	// Deploy has a new TACACS+ key written into the device at once, where
	// the compliance module does that; it does unless told not to.
	Deploy     *bool                    `json:"deploy"`
	Management *deviceManagementRequest `json:"management"`
	// Addresses is the device saved whole — the device once, and every
	// one of its authentication addresses. Sent, they are all there is:
	// an entry of the device left out is removed, and nothing is kept
	// unless all of them can be.
	Addresses *[]deviceAddressRequest `json:"addresses"`
}

// deviceAddressRequest is one authentication address of a device saved
// whole. An address that names an entry is that entry as it stands; one
// that names none is new. As with a single device, what is left out is
// kept — the address's own entry's protocols, virtual domain and
// description — and a blank secret keeps the stored one.
type deviceAddressRequest struct {
	Name string `json:"name,omitempty"`
	IP   string `json:"ip"`
	// AuthProtocols is left nil for an entry whose protocols are not spoken
	// for: they stay as they are.
	AuthProtocols      []string `json:"auth_protocols"`
	AddressDescription *string  `json:"address_description"`
	VDOM               *string  `json:"vdom"`
	RadiusSecret       string   `json:"radius_secret"`
	TacacsKey          string   `json:"tacacs_key"`
}

// deviceSaver is a store that keeps a device and its addresses as one thing.
type deviceSaver interface {
	SaveDevice(ctx context.Context, entries []model.Device, moved string, expected *int64) error
}

// deviceManagementRequest is how the platform is to log in to a device.
// Sent, it replaces what was set — except the servers, which are spoken
// for one by one (compliance.Stated).
type deviceManagementRequest struct {
	Address  string `json:"address"`
	Port     int    `json:"port"`
	Platform string `json:"platform"`
	Profile  string `json:"profile"`
	// Servers are the TACACS+ servers the device has, as the administrator
	// sees them: left out, what is on record stands. The platform reads
	// them off the device itself where it can log in; an administrator
	// marks there which are the platform's, and enters them for a device
	// it cannot read.
	Servers []deviceServerRequest `json:"servers"`
}

// deviceServerRequest is one TACACS+ server of a device as an
// administrator states it: its address, and whether it is the platform's.
type deviceServerRequest struct {
	Address string `json:"address"`
	Ours    bool   `json:"ours"`
}

func (s *Server) handleDeviceCreate(w http.ResponseWriter, r *http.Request) {
	s.saveDevice(w, r, true)
}

func (s *Server) handleDeviceUpdate(w http.ResponseWriter, r *http.Request) {
	s.saveDevice(w, r, false)
}

// badRequest is what an administrator sent that cannot be kept.
type badRequest struct{ msg string }

func (b badRequest) Error() string { return b.msg }

func (s *Server) saveDevice(w http.ResponseWriter, r *http.Request, creating bool) {
	name := r.PathValue("name")
	var req deviceRequest
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if creating {
		name = req.Name
		if name == "" && req.ParentDevice != nil && *req.ParentDevice != "" && validIPOrCIDR(req.IP) {
			name = *req.ParentDevice + "@" + strings.ReplaceAll(req.IP, "/", "_")
		}
	}
	if name == "" {
		writeErr(w, http.StatusBadRequest, "device name required")
		return
	}
	if !creating && req.Name != "" && req.Name != name {
		writeErr(w, http.StatusBadRequest, "name in body and path differ")
		return
	}
	if req.Addresses != nil {
		s.saveDeviceWhole(w, r, creating, name, &req)
		return
	}
	cfg, version, err := s.Store.LoadConfig(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "config load failed")
		return
	}
	// A generated identifier stays stable when an address is edited. Reusing its
	// former IP must still be possible under the same physical device.
	if creating && req.Name == "" {
		used := make(map[string]bool, len(cfg.Devices))
		for _, existing := range cfg.Devices {
			used[existing.Name] = true
			if existing.IP == req.IP {
				writeErr(w, http.StatusConflict, store.ErrDeviceAddress.Error())
				return
			}
		}
		base := name
		for n := 2; used[name]; n++ {
			name = fmt.Sprintf("%s-%d", base, n)
		}
	}
	var d model.Device
	found := false
	for i := range cfg.Devices {
		if cfg.Devices[i].Name == name {
			d, found = cfg.Devices[i], true
		}
	}
	if creating && found {
		writeErr(w, http.StatusConflict, store.ErrDeviceExists.Error())
		return
	}
	if !found && !creating {
		writeErr(w, http.StatusNotFound, "device not found")
		return
	}
	if req.ParentDevice != nil {
		d.ParentDevice = strings.TrimSpace(*req.ParentDevice)
	}
	if req.VDOM != nil {
		d.VDOM = strings.TrimSpace(*req.VDOM)
	}
	if !validIPOrCIDR(req.IP) {
		writeErr(w, http.StatusBadRequest, "ip must be an address or CIDR")
		return
	}
	if req.Site != nil {
		d.Site = strings.TrimSpace(*req.Site)
	}
	if d.ParentDevice != "" {
		var parent *model.Device
		for i := range cfg.Devices {
			if cfg.Devices[i].Name == d.ParentDevice {
				parent = &cfg.Devices[i]
				break
			}
		}
		if parent == nil || parent.ParentDevice != "" || parent.Name == name {
			writeErr(w, http.StatusBadRequest, store.ErrDeviceParent.Error())
			return
		}
		d.Site, req.Vendor = parent.Site, parent.Vendor
		if creating && req.Groups == nil {
			d.Groups = slices.Clone(parent.Groups)
		}
	}
	if (creating || req.Site != nil) && d.Site == "" && d.ParentDevice == "" {
		writeErr(w, http.StatusBadRequest, "device site required")
		return
	}
	now := time.Now()
	d.Name, d.IP = name, req.IP
	// What is left out is kept: the groups (an empty list clears them), and
	// the vendor.
	if req.Groups != nil {
		d.Groups = req.Groups
	}
	if req.Vendor != "" {
		d.Vendor = req.Vendor
	}
	note := map[string]any{"name": name}
	if req.ParentDevice != nil || req.VDOM != nil {
		note["parent_device"], note["vdom"] = d.ParentDevice, d.VDOM
	}
	if req.Site != nil {
		note["site"] = d.Site
	}
	if req.RadiusSecret != "" && req.RadiusSecret != d.RadiusSecret {
		// RADIUS takes one secret per device: the change is the moment.
		d.RadiusSecret, d.RadiusSecretInfo = req.RadiusSecret, &model.KeyInfo{SetAt: now}
		note["radius_secret_changed"] = true
	}
	keyChanged := false
	if req.TacacsKey != "" && req.TacacsKey != d.TacacsKey {
		s.giveKey(r.Context(), &d, req.TacacsKey, now)
		keyChanged = true
		note["tacacs_key_changed"] = true
	}
	if req.AddressDescription != nil {
		d.AddressDescription = strings.TrimSpace(*req.AddressDescription)
		if utf8.RuneCountInString(d.AddressDescription) > 256 {
			writeErr(w, http.StatusBadRequest, "address description must be 256 characters or fewer")
			return
		}
		note["address_description_changed"] = true
	}
	if req.AuthProtocols != nil {
		if err := checkProtocols(req.AuthProtocols, d); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		d.AuthProtocols = req.AuthProtocols
		note["auth_protocols"] = d.AuthProtocols
	}
	if req.Management != nil {
		if err := s.setManagement(r.Context(), &d, *req.Management); err != nil {
			var bad badRequest
			if errors.As(err, &bad) {
				writeErr(w, http.StatusBadRequest, bad.msg)
			} else {
				writeErr(w, http.StatusInternalServerError, "management profile read failed")
			}
			return
		}
		note["management"] = true
	}
	if creating {
		err = s.Store.CreateDevice(r.Context(), d)
	} else if versioned, ok := s.Store.(interface {
		UpdateDeviceAtVersion(context.Context, model.Device, int64) error
	}); ok {
		err = versioned.UpdateDeviceAtVersion(r.Context(), d, version)
	} else {
		err = s.Store.UpsertDevice(r.Context(), d)
	}
	if err != nil {
		if trialError(w, err) {
			return
		}
		if errors.Is(err, store.ErrDeviceChanged) || errors.Is(err, store.ErrPortalGateway) {
			writeErr(w, http.StatusConflict, err.Error())
			return
		}
		if errors.Is(err, store.ErrDeviceParent) || errors.Is(err, store.ErrDeviceAddress) {
			writeErr(w, http.StatusConflict, err.Error())
			return
		}
		if errors.Is(err, store.ErrDeviceExists) {
			writeErr(w, http.StatusConflict, store.ErrDeviceExists.Error())
			return
		}
		if errors.Is(err, store.ErrDeviceSite) {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeErr(w, http.StatusInternalServerError, "upsert failed")
		return
	}
	s.audit(r, "device.upsert", note)
	s.configChanged(r)
	// A new key is written into the device at once where that is the
	// module's to do.
	if keyChanged && (req.Deploy == nil || *req.Deploy) {
		s.deploySoon(name)
	}
	code := http.StatusOK
	if creating {
		code = http.StatusCreated
	}
	writeJSON(w, code, viewOf(d))
}

// saveDeviceWhole saves a device with all of its authentication addresses
// as one thing: nothing of it is kept unless all of it can be. The device
// is named, sited, vendored and grouped once; each address is where the
// device sends its authentication requests from, with the protocols it
// serves and a description. An address naming an entry is that entry as it
// stands, one naming none is new, and an entry left unnamed is removed.
// The entry named for the device is the device's own; where no address
// names it — its own address is done away with — the first address stands
// in that entry's place, and the device keeps its name and all that is
// named after it.
func (s *Server) saveDeviceWhole(w http.ResponseWriter, r *http.Request, creating bool, name string, req *deviceRequest) {
	saver, ok := s.Store.(deviceSaver)
	if !ok {
		writeErr(w, http.StatusNotImplemented, "this store cannot save a device with its addresses")
		return
	}
	cfg, version, err := s.Store.LoadConfig(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "config load failed")
		return
	}
	// The device as it stands, and its other addresses by their entries' names.
	var device *model.Device
	standing := map[string]model.Device{}
	for i := range cfg.Devices {
		d := &cfg.Devices[i]
		switch {
		case d.Name == name:
			device = d
		case d.ParentDevice == name:
			standing[d.Name] = *d
		}
	}
	if creating && device != nil {
		writeErr(w, http.StatusConflict, store.ErrDeviceExists.Error())
		return
	}
	if !creating && device == nil {
		writeErr(w, http.StatusNotFound, "device not found")
		return
	}
	list := *req.Addresses
	if len(list) == 0 {
		writeAddressErr(w, http.StatusBadRequest, "a device needs at least one authentication address", "")
		return
	}
	own := 0
	for i, a := range list {
		if a.Name == name {
			own = i
			break
		}
	}
	// The device once: what it is and how the platform logs in to it.
	var row model.Device
	if device != nil {
		row = *device
	}
	row.Name, row.ParentDevice = name, ""
	if req.Site != nil {
		row.Site = strings.TrimSpace(*req.Site)
	}
	if req.Vendor != "" {
		row.Vendor = req.Vendor
	}
	if req.Groups != nil {
		row.Groups = req.Groups
	}
	if (creating || req.Site != nil) && row.Site == "" {
		writeErr(w, http.StatusBadRequest, "device site required")
		return
	}

	// named says whether an address may stand on the entry it names: one
	// of this device's other entries, and no two addresses on one.
	claimed := map[string]bool{}
	named := func(a deviceAddressRequest) *addressFault {
		switch {
		case a.Name == "":
			return nil
		case a.Name == name:
			return &addressFault{strings.TrimSpace(a.IP), "the device's own address is entered twice"}
		}
		if _, stood := standing[a.Name]; !stood || claimed[a.Name] {
			return &addressFault{strings.TrimSpace(a.IP), "authentication address does not name an entry of this device"}
		}
		claimed[a.Name] = true
		return nil
	}
	now := time.Now()
	var (
		entry   model.Device
		moved   string
		keyed   bool
		fault   *addressFault
		others  []model.Device
		newKeys []string
	)
	chosen := list[own]
	if chosen.Name == name {
		if entry, keyed, fault = s.deviceEntry(r.Context(), chosen, row, now); keyed {
			newKeys = append(newKeys, name)
		}
	} else if fault = named(chosen); fault == nil {
		// The device's own address is done away with: the first one left
		// stands in its place, and the entry it came from with it.
		source, stood := standing[chosen.Name]
		if stood {
			moved = chosen.Name
		}
		var from model.Device
		if from, keyed, fault = s.deviceEntry(r.Context(), chosen, source, now); fault == nil {
			entry = row
			entry.IP, entry.VDOM, entry.AddressDescription, entry.AuthProtocols = from.IP, from.VDOM, from.AddressDescription, from.AuthProtocols
			entry.RadiusSecret, entry.RadiusSecretInfo, entry.TacacsKey, entry.TacacsKeyInfo = from.RadiusSecret, from.RadiusSecretInfo, from.TacacsKey, from.TacacsKeyInfo
			// An account set for that entry is the device's to log in with.
			if entry.Management == nil {
				entry.Management = from.Management
			}
			if keyed {
				newKeys = append(newKeys, name)
			}
		}
	}
	used := make(map[string]bool, len(cfg.Devices))
	for _, d := range cfg.Devices {
		used[d.Name] = true
	}
	for i, a := range list {
		if fault != nil || i == own {
			continue
		}
		if fault = named(a); fault != nil {
			break
		}
		// A new address takes an entry of its own, named for the device
		// and the address, which stays its name when the address is edited.
		d, given, f := s.deviceEntry(r.Context(), a, standing[a.Name], now)
		if f != nil {
			fault = f
			break
		}
		if a.Name == "" {
			d.Name = name + "@" + strings.ReplaceAll(d.IP, "/", "_")
			for n := 2; used[d.Name]; n++ {
				d.Name = fmt.Sprintf("%s-%d", name+"@"+strings.ReplaceAll(d.IP, "/", "_"), n)
			}
			used[d.Name] = true
		}
		if given {
			newKeys = append(newKeys, d.Name)
		}
		d.ParentDevice, d.Site, d.Vendor = name, row.Site, row.Vendor
		d.Groups = slices.Clone(row.Groups)
		others = append(others, d)
	}
	if fault == nil && req.Management != nil {
		if err := s.setManagement(r.Context(), &entry, *req.Management); err != nil {
			var bad badRequest
			if errors.As(err, &bad) {
				writeErr(w, http.StatusBadRequest, bad.msg)
			} else {
				writeErr(w, http.StatusInternalServerError, "management profile read failed")
			}
			return
		}
	}
	if fault != nil {
		writeAddressErr(w, http.StatusBadRequest, fault.msg, fault.address)
		return
	}
	entries := append([]model.Device{entry}, others...)
	// The authentication service tells addresses apart by the source
	// address alone: one entered twice is not two clients, whatever their
	// descriptions say.
	networks := make([]netip.Prefix, len(entries))
	entered := map[netip.Prefix]bool{}
	for i, e := range entries {
		networks[i] = addressNetwork(e.IP)
		if entered[networks[i]] {
			writeAddressErr(w, http.StatusBadRequest, "authentication address is entered twice", e.IP)
			return
		}
		entered[networks[i]] = true
	}
	for i, e := range entries {
		if addressRegistered(e, networks[i], name, len(entries) > 1, cfg.Devices) {
			writeAddressErr(w, http.StatusConflict, store.ErrDeviceAddress.Error(), e.IP)
			return
		}
	}
	var expected *int64
	if !creating {
		expected = &version
	}
	if err := saver.SaveDevice(r.Context(), entries, moved, expected); err != nil {
		if trialError(w, err) {
			return
		}
		switch {
		case errors.Is(err, store.ErrPortalGateway), errors.Is(err, store.ErrDeviceChanged), errors.Is(err, store.ErrDeviceExists),
			errors.Is(err, store.ErrDeviceAddress), errors.Is(err, store.ErrDeviceParent), errors.Is(err, store.ErrAPConflict):
			writeErr(w, http.StatusConflict, err.Error())
		case errors.Is(err, store.ErrDeviceSite):
			writeErr(w, http.StatusBadRequest, err.Error())
		default:
			writeErr(w, http.StatusInternalServerError, "device save failed")
		}
		return
	}
	note := map[string]any{"name": name, "addresses": len(entries)}
	if len(newKeys) > 0 {
		note["tacacs_key_changed"] = newKeys
	}
	if req.Management != nil {
		note["management"] = true
	}
	if req.Site != nil {
		note["site"] = row.Site
	}
	if moved != "" {
		note["address_moved_from"] = moved
	}
	s.audit(r, "device.upsert", note)
	s.configChanged(r)
	// A new key is written into the device at once where that is the
	// module's to do.
	if req.Deploy == nil || *req.Deploy {
		for _, named := range newKeys {
			s.deploySoon(named)
		}
	}
	views := make([]deviceView, len(entries))
	for i := range entries {
		views[i] = viewOf(entries[i])
	}
	code := http.StatusOK
	if creating {
		code = http.StatusCreated
	}
	writeJSON(w, code, map[string]any{"device": views[0], "addresses": views})
}

// addressFault is what cannot be kept about one of a device's addresses,
// and the address it is about.
type addressFault struct{ address, msg string }

// writeAddressErr refuses a device for the sake of one address, and says
// which, for the editor to go to.
func writeAddressErr(w http.ResponseWriter, code int, msg, address string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(struct {
		Error   string `json:"error"`
		Address string `json:"address,omitempty"`
	}{msg, address})
}

// deviceEntry is an address as it is to stand: the entry it is — empty
// for one that is new — with what the request says of it. What the request
// leaves out is kept. keyed says a TACACS+ key was given.
func (s *Server) deviceEntry(ctx context.Context, a deviceAddressRequest, base model.Device, now time.Time) (d model.Device, keyed bool, fault *addressFault) {
	d = base
	d.IP = strings.TrimSpace(a.IP)
	if !validIPOrCIDR(d.IP) {
		return d, false, &addressFault{d.IP, "ip must be an address or CIDR"}
	}
	if a.VDOM != nil {
		d.VDOM = strings.TrimSpace(*a.VDOM)
	}
	if a.AddressDescription != nil {
		d.AddressDescription = strings.TrimSpace(*a.AddressDescription)
		if utf8.RuneCountInString(d.AddressDescription) > 256 {
			return d, false, &addressFault{d.IP, "address description must be 256 characters or fewer"}
		}
	}
	if a.RadiusSecret != "" && a.RadiusSecret != d.RadiusSecret {
		// RADIUS takes one secret per address: the change is the moment.
		d.RadiusSecret, d.RadiusSecretInfo = a.RadiusSecret, &model.KeyInfo{SetAt: now}
	}
	if a.TacacsKey != "" && a.TacacsKey != d.TacacsKey {
		s.giveKey(ctx, &d, a.TacacsKey, now)
		keyed = true
	}
	if a.AuthProtocols != nil {
		if err := checkProtocols(a.AuthProtocols, d); err != nil {
			return d, false, &addressFault{d.IP, err.Error()}
		}
		d.AuthProtocols = slices.Clone(a.AuthProtocols)
	}
	return d, keyed, nil
}

// addressNetwork is what an address is told by: the address itself, or
// the network of a range — 192.0.2.1 and 192.0.2.1/32 being one.
func addressNetwork(ip string) netip.Prefix {
	if addr, err := netip.ParseAddr(ip); err == nil {
		return netip.PrefixFrom(addr, addr.BitLen()).Masked()
	}
	prefix, _ := netip.ParsePrefix(ip)
	return prefix.Masked()
}

// addressRegistered says whether an address cannot stand because another
// device's entry is the same network, where either is spoken for — an
// address of a device with several, or one serving named protocols.
// Clients that stood alone before either was may share a range.
func addressRegistered(e model.Device, network netip.Prefix, device string, several bool, all []model.Device) bool {
	for _, o := range all {
		// The device's own entries — those going as much as those staying —
		// are told apart among themselves.
		if o.Name == device || o.ParentDevice == device || addressNetwork(o.IP) != network {
			continue
		}
		if e.ParentDevice != "" || e.AuthProtocols != nil || several ||
			o.AuthProtocols != nil || o.ParentDevice != "" || isDeviceWithAddresses(o.Name, all) {
			return true
		}
	}
	return false
}

// isDeviceWithAddresses says whether a device has entries other than its own.
func isDeviceWithAddresses(name string, all []model.Device) bool {
	for _, x := range all {
		if x.ParentDevice == name {
			return true
		}
	}
	return false
}

// checkProtocols says whether the protocols an address is to serve can be
// kept: at least one, each known and named once, each with a secret to
// serve it with, and a RADIUS one FreeRADIUS can be given.
func checkProtocols(protocols []string, d model.Device) error {
	if len(protocols) == 0 {
		return errors.New("select at least one authentication protocol")
	}
	for i, protocol := range protocols {
		if (protocol != "radius" && protocol != "tacacs") || slices.Contains(protocols[:i], protocol) {
			return errors.New("unknown or duplicate authentication protocol")
		}
		if (protocol == "radius" && d.RadiusSecret == "") || (protocol == "tacacs" && d.TacacsKey == "") {
			return errors.New("selected protocol requires a shared secret")
		}
	}
	if slices.Contains(protocols, "radius") && !freeradius.ValidClientSecret(d.RadiusSecret) {
		return errors.New("RADIUS shared secret cannot be used in the client configuration")
	}
	return nil
}

// giveKey gives a device a new TACACS+ key: it is its current one from
// now, and the one it had stays accepted beside it for a while, so that
// the device can be moved over without a gap. Under the compliance module
// the policy says how long, and who ends it; without it, two weeks.
func (s *Server) giveKey(ctx context.Context, d *model.Device, key string, now time.Time) {
	old := d.TacacsKey
	d.TacacsKey = key
	info := &model.KeyInfo{SetAt: now}
	if old != "" {
		until := now.Add(14 * 24 * time.Hour)
		if policy, err := s.policy(ctx); err == nil {
			until = time.Time{}
			if !policy.Enabled || policy.ExpirePrevious {
				until = now.Add(time.Duration(policy.OverlapDays) * 24 * time.Hour)
			}
		}
		info.Rotation = &model.KeyRotation{Previous: old, PreviousUntil: until}
	}
	d.TacacsKeyInfo = info
}

// policy is the compliance module's settings; an error when the store has
// no settings to keep them in.
func (s *Server) policy(ctx context.Context) (compliance.Policy, error) {
	if s.rotator == nil {
		return compliance.Policy{}, errors.New("compliance is not configured")
	}
	return s.rotator.Policy(ctx)
}

// setManagement says how the platform logs in to a device. A device
// reached at another address, or on another port, is another machine as
// far as its SSH host key goes: the key accepted for the old one is not
// held against it.
func (s *Server) setManagement(ctx context.Context, d *model.Device, m deviceManagementRequest) error {
	if m.Port < 0 || m.Port > 65535 {
		return badRequest{"management.port must be between 1 and 65535"}
	}
	if m.Address != "" {
		if _, err := netip.ParseAddr(m.Address); err != nil {
			return badRequest{"management.address must be an address"}
		}
	}
	if m.Platform != "" && !slices.Contains(devmgmt.Platforms, devmgmt.Platform(m.Platform)) {
		return badRequest{"management.platform must be one of ios, nxos, asa or huawei"}
	}
	if m.Profile != "" {
		ks := s.keys()
		if ks == nil {
			return badRequest{"device key management is not configured"}
		}
		if _, err := ks.Profile(ctx, m.Profile); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return badRequest{fmt.Sprintf("no such management profile: %s", m.Profile)}
			}
			return err
		}
	}
	// The servers on record are the device's whoever reaches it; what the
	// request states of them is said on top.
	keep := ""
	var servers []model.DeviceServer
	if old := d.Management; old != nil {
		servers = old.Servers
		if old.Address == m.Address && old.Port == m.Port {
			keep = old.HostKey
		}
	}
	if m.Servers != nil {
		stated := make([]model.DeviceServer, 0, len(m.Servers))
		for _, s := range m.Servers {
			s.Address = strings.TrimSpace(s.Address)
			if _, err := netip.ParseAddr(s.Address); err != nil {
				return badRequest{"management.servers: each address must be an address"}
			}
			stated = append(stated, model.DeviceServer{Address: s.Address, Ours: s.Ours})
		}
		servers = compliance.Stated(servers, stated)
	}
	d.Management = &model.DeviceManagement{
		Address: m.Address, Port: m.Port, Platform: m.Platform, Profile: m.Profile, HostKey: keep, Servers: servers,
	}
	return nil
}

// deploySoon has the device's current key written into it, in its own
// time: logging in to a device takes longer than a form should wait.
func (s *Server) deploySoon(name string) {
	if s.rotator == nil {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		_, err := s.rotator.DeployNow(ctx, name)
		if err != nil && !errors.Is(err, compliance.ErrOff) && !errors.Is(err, compliance.ErrOpen) &&
			!errors.Is(err, compliance.ErrNotManaged) && !errors.Is(err, store.ErrNotFound) {
			s.Log.Warn("key not written into device after its save", "device", name, "err", err)
		}
	}()
}

// handleDeviceDelete removes a device — with every one of its
// authentication addresses — or, named by one of them, that address alone.
func (s *Server) handleDeviceDelete(w http.ResponseWriter, r *http.Request) {
	name, _ := url.PathUnescape(r.PathValue("name"))
	err := s.Store.DeleteDevice(r.Context(), name)
	if mapStoreErr(w, err, "device") {
		return
	}
	s.audit(r, "device.delete", map[string]any{"name": name})
	s.configChanged(r)
	w.WriteHeader(http.StatusNoContent)
}

func validIPOrCIDR(s string) bool {
	if ip, err := netip.ParseAddr(s); err == nil {
		_ = ip
		return true
	}
	_, err := netip.ParsePrefix(s)
	return err == nil
}

func (s *Server) device(ctx context.Context, name string) (*model.Device, error) {
	cfg, _, err := s.Store.LoadConfig(ctx)
	if err != nil {
		return nil, err
	}
	for i := range cfg.Devices {
		if cfg.Devices[i].Name == name {
			return &cfg.Devices[i], nil
		}
	}
	return nil, store.ErrNotFound
}

// ── the accounts the platform logs in to devices with ──

type profileView struct {
	Name              string `json:"name"`
	Username          string `json:"username"`
	PasswordSet       bool   `json:"password_set"`
	EnablePasswordSet bool   `json:"enable_password_set"`
	CreatedAt         string `json:"created_at,omitempty"`
	Devices           int    `json:"devices"`
}

func (s *Server) handleProfileList(w http.ResponseWriter, r *http.Request) {
	ks := s.keys()
	if ks == nil {
		writeErr(w, http.StatusNotImplemented, "device key management is not configured")
		return
	}
	profiles, err := ks.ListProfiles(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "profiles read failed")
		return
	}
	cfg, _, err := s.Store.LoadConfig(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "config load failed")
		return
	}
	out := make([]profileView, len(profiles))
	for i, p := range profiles {
		v := profileView{Name: p.Name, Username: p.Username, PasswordSet: p.Password != "",
			EnablePasswordSet: p.EnablePassword != "", CreatedAt: stamp(p.CreatedAt)}
		for _, d := range cfg.Devices {
			if d.Management != nil && d.Management.Profile == p.Name {
				v.Devices++
			}
		}
		out[i] = v
	}
	writeJSON(w, http.StatusOK, map[string]any{"profiles": out})
}

// profileRequest is a management profile as an administrator sends it:
// its passwords are write-only, and one left out keeps the one it has.
type profileRequest struct {
	Name           string `json:"name"`
	Username       string `json:"username"`
	Password       string `json:"password"`
	EnablePassword string `json:"enable_password"`
}

func (s *Server) handleProfileUpsert(w http.ResponseWriter, r *http.Request) {
	ks := s.keys()
	if ks == nil {
		writeErr(w, http.StatusNotImplemented, "device key management is not configured")
		return
	}
	var req profileRequest
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !serverNameRE.MatchString(req.Name) {
		writeErr(w, http.StatusBadRequest, "name must be 1-63 letters, digits or hyphens, starting with a letter or digit")
		return
	}
	if req.Username == "" {
		writeErr(w, http.StatusBadRequest, "username required")
		return
	}
	_, err := ks.Profile(r.Context(), req.Name)
	creating := errors.Is(err, store.ErrNotFound)
	if err != nil && !creating {
		writeErr(w, http.StatusInternalServerError, "profile read failed")
		return
	}
	if creating && len(req.Password) < 8 {
		writeErr(w, http.StatusBadRequest, "password must be at least 8 characters")
		return
	}
	if err := ks.UpsertProfile(r.Context(), store.ManagementProfile{
		Name: req.Name, Username: req.Username, Password: req.Password, EnablePassword: req.EnablePassword,
	}); err != nil {
		writeErr(w, http.StatusInternalServerError, "profile save failed")
		return
	}
	s.audit(r, "management_profile.upsert", map[string]any{
		"name": req.Name, "created": creating, "password_changed": req.Password != ""})
	stored, _ := ks.Profile(r.Context(), req.Name)
	code := http.StatusOK
	if creating {
		code = http.StatusCreated
	}
	writeJSON(w, code, profileView{Name: stored.Name, Username: stored.Username,
		PasswordSet: stored.Password != "", EnablePasswordSet: stored.EnablePassword != "", CreatedAt: stamp(stored.CreatedAt)})
}

func (s *Server) handleProfileDelete(w http.ResponseWriter, r *http.Request) {
	ks := s.keys()
	if ks == nil {
		writeErr(w, http.StatusNotImplemented, "device key management is not configured")
		return
	}
	name := r.PathValue("name")
	err := ks.DeleteProfile(r.Context(), name)
	if errors.Is(err, store.ErrProfileInUse) {
		writeErr(w, http.StatusConflict, "management profile is used by devices")
		return
	}
	if mapStoreErr(w, err, "management profile") {
		return
	}
	s.audit(r, "management_profile.delete", map[string]any{"name": name})
	w.WriteHeader(http.StatusNoContent)
}

// handleManagementTest logs in to a device with the account set for it,
// and says what it found — changing nothing on the device.
func (s *Server) handleManagementTest(w http.ResponseWriter, r *http.Request) {
	ks := s.keys()
	if ks == nil {
		writeErr(w, http.StatusNotImplemented, "device key management is not configured")
		return
	}
	name := r.PathValue("name")
	var req struct {
		Address       string `json:"address"`
		Port          int    `json:"port"`
		Profile       string `json:"profile"`
		AcceptHostKey bool   `json:"accept_host_key"`
	}
	if r.ContentLength != 0 {
		if err := decode(r, &req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	d, err := s.device(r.Context(), name)
	if mapStoreErr(w, err, "device") {
		return
	}
	m := model.DeviceManagement{}
	if d.Management != nil {
		m = *d.Management
	}
	// What the request overrides is tried, and nothing of it kept.
	trial := req.Address != "" || req.Port != 0 || req.Profile != ""
	if req.Address != "" {
		m.Address = req.Address
	}
	if req.Port != 0 {
		m.Port = req.Port
	}
	if req.Profile != "" {
		m.Profile = req.Profile
	}
	if m.Profile == "" {
		writeErr(w, http.StatusBadRequest, "the device has no management account")
		return
	}
	profile, err := ks.Profile(r.Context(), m.Profile)
	if mapStoreErr(w, err, "management profile") {
		return
	}
	dev := *d
	dev.Management = &m
	if compliance.Address(dev) == "" {
		writeErr(w, http.StatusBadRequest, "the device has no address to log in to")
		return
	}
	known, err := s.known(r.Context(), *d)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "key activity read failed")
		return
	}
	target := devmgmt.Target{
		Address: compliance.Address(dev), Port: m.Port, User: profile.Username, Password: profile.Password,
		EnablePassword: profile.EnablePassword, HostKey: m.HostKey, Timeout: 20 * time.Second,
	}
	check, err := s.ManagementTest(r.Context(), target, known.Ours())
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "unreachable": strings.TrimPrefix(err.Error(), "devmgmt: ")})
		return
	}
	// The servers the device has, now that it said: kept with it, for an
	// administrator to say which are the platform's. Not of an address
	// tried in the device's place, nor of a machine that is not the one
	// whose host key was accepted.
	if kept := compliance.Kept(m.Servers, check.Servers); !trial && !check.HostKeyChanged && len(check.Servers) > 0 {
		if err := ks.SetDeviceServers(r.Context(), name, kept); err != nil {
			s.Log.Error("could not keep the servers read off a device", "device", name, "err", err)
		} else if d.Management != nil {
			// The device as held here says so too, for what is kept of it
			// below.
			d.Management.Servers = kept
		}
	}
	// The host key of the device as set — never of an address tried in
	// its place — is kept: the one presented, once the administrator says
	// so; or, at a first contact, the one accepted.
	if !trial && check.HostKey != "" && (check.HostKeyChanged && req.AcceptHostKey || !check.HostKeyChanged && m.HostKey == "") {
		if err := ks.AcceptHostKey(r.Context(), name, check.HostKey); err != nil {
			writeErr(w, http.StatusInternalServerError, "host key not kept")
			return
		}
		check.HostKeyChanged = false
		s.audit(r, "device.host_key_accepted", map[string]any{"name": name, "fingerprint": devmgmt.Fingerprint(check.HostKey)})
	}
	// What platform it is, now that it said.
	if !trial && m.Platform == "" && check.Platform != "" {
		if d.Management == nil {
			d.Management = &model.DeviceManagement{}
		}
		d.Management.Platform = string(check.Platform)
		if err := s.Store.UpsertDevice(r.Context(), *d); err == nil {
			s.configChanged(r)
		}
	}
	raw, _ := json.Marshal(check)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	out["ok"] = len(check.Refused) == 0 && !check.LoginRefused && !check.HostKeyChanged && check.Entries > 0
	out["host_key_fingerprint"] = devmgmt.Fingerprint(check.HostKey)
	writeJSON(w, http.StatusOK, out)
}

// known is what tells a device's servers apart: what the authentication
// log says the devices send to the platform, what it says this one does,
// and what an administrator said of its servers.
func (s *Server) known(ctx context.Context, d model.Device) (compliance.Known, error) {
	activity, err := s.keys().KeyActivity(ctx, time.Now().Add(-30*24*time.Hour))
	if err != nil {
		return compliance.Known{}, err
	}
	seen := map[string]bool{}
	// A range is not one device: nothing in the log can be its address.
	if own := compliance.OwnAddress(d.IP); own != "" {
		seen = compliance.SentTo(activity[own].Servers)
	}
	return compliance.KnownFor(d, compliance.ReachedAt(activity), seen), nil
}

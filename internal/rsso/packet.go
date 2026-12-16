package rsso

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"time"

	"layeh.com/radius"
	"layeh.com/radius/rfc2865"
	"layeh.com/radius/rfc2866"
	"layeh.com/radius/rfc2869"

	"halocta/internal/model"
)

func sendAccounting(ctx context.Context, t model.AccountingTarget, e Event) error {
	p := radius.New(radius.CodeAccountingRequest, []byte(t.Secret))
	kinds := map[string]rfc2866.AcctStatusType{"start": 1, "stop": 2, "update": 3}
	for _, err := range []error{
		rfc2866.AcctStatusType_Set(p, kinds[e.Status]),
		rfc2865.UserName_SetString(p, e.User),
		rfc2865.FramedIPAddress_Set(p, net.ParseIP(e.IP)),
		rfc2866.AcctSessionID_SetString(p, e.ID),
		rfc2865.ProxyState_SetString(p, Marker),
		rfc2869.EventTimestamp_Set(p, time.Unix(e.At, 0)),
		rfc2866.AcctDelayTime_Set(p, rfc2866.AcctDelayTime(max(0, time.Now().Unix()-e.At))),
	} {
		if err != nil {
			return err
		}
	}
	if e.Station != "" {
		if err := rfc2865.CallingStationID_SetString(p, e.Station); err != nil {
			return err
		}
	}
	if len(e.Group) > 0 {
		if err := rfc2865.Class_Set(p, e.Group); err != nil {
			return err
		}
	}
	if validIP(e.NAS) {
		if err := rfc2865.NASIPAddress_Set(p, net.ParseIP(e.NAS)); err != nil {
			return err
		}
	}
	if e.Seconds != 0 {
		if err := rfc2866.AcctSessionTime_Set(p, rfc2866.AcctSessionTime(e.Seconds)); err != nil {
			return err
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	response, err := radius.Exchange(ctx, p, net.JoinHostPort(t.Address, strconv.Itoa(t.Port)))
	if err != nil {
		return err
	}
	if response.Code != radius.CodeAccountingResponse || response.Identifier != p.Identifier {
		return fmt.Errorf("unexpected accounting response")
	}
	return nil
}

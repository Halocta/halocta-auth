//go:build !linux

package dhcpprofile

import (
	"context"
	"errors"
)

func openCapture(inputGroup) (reader, error) {
	return nil, errors.New("DHCP capture requires a Linux site node")
}
func openRelay(context.Context, inputGroup) (reader, error) {
	return nil, errors.New("interface-bound relay capture requires a Linux site node")
}

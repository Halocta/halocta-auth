package oui

import (
	"strings"
	"testing"
)

func TestReadIEEECSV(t *testing.T) {
	const header = "Registry,Assignment,Organization Name,Organization Address\r\n"
	var data Dataset
	file := header + "MA-L,080030,Org B,\r\nMA-L,080030,\"Org A, Inc.\",\r\nMA-L,080030,Org B,\r\n"
	if err := data.Read(strings.NewReader(file), "MA-L"); err != nil {
		t.Fatal(err)
	}
	if got := data.Names["080030"]; got != "Org A, Inc. / Org B" {
		t.Fatalf("duplicate holder names: %s", got)
	}
	if data.Complete() == nil {
		t.Fatal("incomplete registry was accepted")
	}
	if err := data.Read(strings.NewReader(file), ""); err == nil {
		t.Fatal("duplicate registry accepted")
	}
	for _, bad := range []string{header, header + "MA-S,00000C,Wrong length,", header + "MA-M,0000XX0,Bad hex,", header + "MA-L,001122,,", header + "MA-L,001122,Org,\nMA-S,00000CAAA,Other,"} {
		var partial Dataset
		if err := partial.Read(strings.NewReader(bad), ""); err == nil {
			t.Errorf("accepted invalid CSV %q", bad)
		}
	}
}

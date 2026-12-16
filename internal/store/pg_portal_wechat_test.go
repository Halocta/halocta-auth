package store

import (
	"errors"
	"testing"

	"halocta/internal/model"
)

func TestPGWeChatSiteCredentials(t *testing.T) {
	pg, ctx := distTestStore(t)
	if err := pg.UpsertSite(ctx, Site{Name: "east"}); err != nil {
		t.Fatal(err)
	}
	app := model.PortalApp{ClientID: "wx0123456789abcdef", Secret: "site-secret"}
	if err := pg.SavePortalApp(ctx, "east", "wechat", app); err != nil {
		t.Fatal(err)
	}
	stored, err := pg.PortalApps(ctx, "east")
	if err != nil || stored["wechat"] != app {
		t.Fatal("could not read back the site application", err)
	}
	app.Secret = ""
	if err := pg.SavePortalApp(ctx, "east", "wechat", app); err != nil {
		t.Fatal(err)
	}
	app.ClientID = "wx1123456789abcdef"
	if err := pg.SavePortalApp(ctx, "east", "wechat", app); !errors.Is(err, ErrPortalSecretRequired) {
		t.Fatal("AppID change must also replace the secret")
	}
}

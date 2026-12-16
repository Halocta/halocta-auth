package adminapi

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"halocta/internal/model"
)

func TestPortalFlowIcons(t *testing.T) {
	for _, icon := range []string{"person", "user-plus", "mail", "phone", "lock"} {
		if err := (model.PortalFlowIcons{"signup": icon}).Validate(); err != nil {
			t.Fatal(err)
		}
	}
	for _, icons := range []model.PortalFlowIcons{{"password": "<svg>"}, {"not-a-flow": "mail"}} {
		if err := (model.PortalSettings{FlowIcons: icons}).Validate(); err == nil {
			t.Errorf("accepted unsupported icon settings %v", icons)
		}
	}
	for _, tc := range []struct {
		icon string
		code int
	}{
		{"mail", 200}, {"https://example.org/icon.svg", 400},
	} {
		body := `{"state":"pending","methods":{"password":true,"flow_labels":{"password":"Employees"},"flow_icons":{"password":"` + tc.icon + `"}}}`
		w := httptest.NewRecorder()
		(&Server{}).handlePortalPagePreview(w, httptest.NewRequest("POST", "/", strings.NewReader(body)))
		if w.Code != tc.code {
			t.Fatalf("icon %q, response %d", tc.icon, w.Code)
		}
		if tc.code == 200 {
			var response struct{ HTML string }
			if json.Unmarshal(w.Body.Bytes(), &response) != nil || !strings.Contains(response.HTML, "Employees") ||
				!strings.Contains(response.HTML, `d="m2 6 10 7 10-7"`) || !strings.Contains(response.HTML, `name="password"`) {
				t.Error("single login option must show its chosen label and envelope icon while preserving the password form")
			}
		}
	}
}

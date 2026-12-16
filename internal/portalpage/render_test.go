package portalpage

import (
	"strings"
	"testing"

	"halocta/internal/model"
)

func TestGuestLayoutsAndStates(t *testing.T) {
	for _, tc := range []struct {
		name   string
		layout string
		view   View
		want   []string
		absent []string
	}{
		{"email", "", View{State: "pending", Method: "email", Message: "邮件已送达", EmailAddress: "guest@example.test", Password: true, Email: true, Notice: true, CodeSent: true},
			[]string{`open><summary>使用邮箱验证码`, `value="guest@example.test"`, `role="status"`, `name="code"`}, nil},
		{"wait", "", View{State: "reauth", Token: "ticket"}, []string{`http-equiv="refresh"`, `href="/portal/ticket"`}, nil},
		{"preview wait", "", View{State: "reauth", Preview: true}, []string{"正在等待设备重新认证"}, []string{`http-equiv="refresh"`}},
		{"granted", "", View{State: "granted"}, []string{"设备已获授权"}, []string{`method="post"`}},
		{"gateway granted", "", View{State: "granted", Gateway: true}, []string{"已连接访客网络", "网关已为此设备开放网络访问"}, []string{`method="post"`, "等待网关放行"}},
		{"expired classic", "classic", View{State: "expired"}, []string{"重新连接访客网络"}, []string{`method="post"`}},
		{"classic", "classic", View{State: "pending", Password: true}, []string{`<button>登录并申请接入</button>`}, []string{`class="sheet`}},
		{"guest choices", "classic", View{State: "pending", Apply: true, QR: true, Password: true, GuestPass: true, WeCom: true, WeChat: true, WeComLogin: true},
			[]string{"申请访客接入", "访客账号登录", "使用站点账号登录", "微信扫一扫", "企业微信扫码登录"}, []string{"使用企业微信登录", "没有可用的认证方式"}},
		{"preview registration", "", View{State: "pending", Apply: true, QR: true, Approval: true, Preview: true},
			[]string{"访客姓名或称呼", "提交访客申请"}, []string{"示例审批二维码", "name=\"password\"", "http-equiv=\"refresh\""}},
		{"guest credential error", "", View{State: "pending", Username: "visitor", Password: true, GuestPass: true, Method: "guest-pass"},
			[]string{"value=\"visitor\" autocomplete=\"section-guest username\""}, []string{"value=\"visitor\" autocomplete=\"username\""}},
		{"no methods", "", View{State: "pending"}, []string{"没有可用的认证方式"}, []string{`method="post"`}},
		{"approval preview", "", View{State: "pending", Approval: true, QR: true, Preview: true, External: true},
			[]string{"申请访客审批", "示例审批二维码", "data:image/png;base64,", "提交企业审批"}, []string{`src="/portal/`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var html strings.Builder
			if err := Render(&html, model.PortalPage{Brand: "独立访客网", Layout: tc.layout}, tc.view); err != nil {
				t.Fatal(err)
			}
			for _, text := range append(tc.want, "独立访客网") {
				if !strings.Contains(html.String(), text) {
					t.Errorf("missing %q", text)
				}
			}
			for _, text := range tc.absent {
				if strings.Contains(html.String(), text) {
					t.Errorf("unexpected %q", text)
				}
			}
		})
	}
}

func TestGuestPageKeepsStoredPalette(t *testing.T) {
	for _, theme := range []string{"", "ocean", "forest", "plum", "graphite"} {
		var html strings.Builder
		err := Render(&html, model.PortalPage{Theme: theme}, View{Password: true})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(html.String(), `<body class="`+theme+`"`) {
			t.Errorf("render changed the stored theme %q", theme)
		}
	}
}

func TestControllerNetworkResult(t *testing.T) {
	for _, tc := range []struct {
		status, title, refresh string
		seconds                int
		preview                bool
	}{
		{"success", "认证成功", "30", 270, false},
		{"success", "认证成功", "7", 7, false},
		{"success", "认证成功", "", 270, true},
		{"pending", "正在确认接入", "2", 0, false},
		{"pending", "正在确认接入", "", 0, true},
		{"failed", "认证失败", "", 0, false},
		{"expired", "本次连接已结束", "", 0, false},
		{"unknown", "未找到本次登录", "", 0, false},
		{"unavailable", "暂时无法确认认证结果", "", 0, false},
		{"other", "暂时无法确认认证结果", "", 0, false},
	} {
		t.Run(tc.status, func(t *testing.T) {
			var html strings.Builder
			view := View{State: "controller-return", Gateway: true, Preview: tc.preview,
				RedirectAfter: "https://untrusted.example", NetworkResult: &NetworkResult{
					Status: tc.status, Account: "a***<test>", StartedAt: "09:15", ExpiresAt: "09:20",
					RemainingSeconds: tc.seconds, Refresh: true,
				}}
			if err := Render(&html, model.PortalPage{Layout: "classic", Success: "欢迎来访"}, view); err != nil {
				t.Fatal(err)
			}
			body := html.String()
			if !strings.Contains(body, "<h1>"+tc.title+"</h1>") || !strings.Contains(body, "<title>"+tc.title) {
				t.Errorf("missing result heading or title %q", tc.title)
			}
			for _, part := range []string{"<form", "<script", "检查网络连接", "untrusted.example", "a***<test>"} {
				if strings.Contains(body, part) {
					t.Errorf("unexpected %q", part)
				}
			}
			for _, part := range []string{"认证成功", "您已连接到访客网络", "欢迎来访", "a***&lt;test&gt;", "09:15", "09:20", "剩余时长"} {
				if strings.Contains(body, part) != (tc.status == "success") {
					t.Errorf("unexpected visibility of %q", part)
				}
			}
			if tc.refresh == "" {
				if strings.Contains(body, `http-equiv="refresh"`) {
					t.Error("unexpected automatic refresh")
				}
			} else if !strings.Contains(body, `http-equiv="refresh" content="`+tc.refresh+`;url=/portal/network/return"`) {
				t.Error("missing same-origin refresh")
			}
		})
	}
}

func TestControllerReturnWithoutTimers(t *testing.T) {
	for _, result := range []*NetworkResult{nil, {Status: "success"}, {Status: "pending"}} {
		var html strings.Builder
		if err := Render(&html, model.PortalPage{}, View{State: "controller-return", Gateway: true, NetworkResult: result}); err != nil {
			t.Fatal(err)
		}
		body := html.String()
		for _, part := range []string{`http-equiv="refresh"`, "会自动更新", "剩余时长", "有效期至", "登录账号", "接入时间"} {
			if strings.Contains(body, part) {
				t.Errorf("unexpected %q", part)
			}
		}
		if strings.Contains(body, "检查网络连接") != (result == nil) {
			t.Error("legacy controllers must keep a neutral result")
		}
	}
}

func TestNetworkResultRemaining(t *testing.T) {
	for seconds, want := range map[int]string{
		-1: "", 0: "", 7: "7 秒", 60: "1 分钟", 270: "4 分 30 秒",
		3600: "1 小时", 3780: "1 小时 3 分",
	} {
		if got := (NetworkResult{RemainingSeconds: seconds}).Remaining(); got != want {
			t.Errorf("%d seconds rendered as %q, want %q", seconds, got, want)
		}
	}
}

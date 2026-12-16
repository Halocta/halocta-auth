// Package adjoin manages a site's domain membership. Only a credential-free
// target and the corresponding result travel between the manager and a node.
package adjoin

import "time"

const LegacyID = "_site"
const LegacySocket = "/var/lib/samba/winbindd_privileged/halocta-manage.sock"

type Target struct {
	Realm   string `json:"realm"`
	Machine string `json:"machine"`
	Source  string `json:"source"`
	Account string `json:"account,omitempty"`
}
type Member struct {
	Target
	ID     string `json:"id"`
	Domain string `json:"domain"`
	State  string `json:"state"`
}
type Report struct {
	Member
	Completed string `json:"completed,omitempty"`
	Result    string `json:"result,omitempty"`
}
type View struct {
	Member
	Seen   time.Time `json:"seen"`
	Phase  string    `json:"phase"`
	Result string    `json:"result,omitempty"`
}
type Order struct {
	Target
	Ticket string    `json:"ticket"`
	Until  time.Time `json:"until"`
}

// LocalRequest is exchanged only through a root-only Unix socket.
type LocalRequest struct {
	Realm    string
	Machine  string
	Username string
	Password string
}

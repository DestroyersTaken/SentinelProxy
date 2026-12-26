package engine

import (
	"net/netip"
	"testing"

	"github.com/DestroyersTaken/SentinelProxy/internal/config"
	"github.com/DestroyersTaken/SentinelProxy/internal/logx"
)

// After a rule edit, open direct connections that should now be proxied are
// closed; the others keep running.
func TestApplyClosesMisroutedConnections(t *testing.T) {
	e := New(logx.New(10))
	defer e.Close()
	closed := map[string]bool{}
	open := func(app, action string) {
		c := e.Tracker.Open("tcp", "intercept", netip.MustParseAddrPort("10.0.0.2:5000"), netip.MustParseAddrPort("93.184.216.34:443"), 443, app, 1, "")
		e.Tracker.Route(c, action, "", "", "")
		c.SetCloser(func() { closed[app] = true })
	}
	open("game.exe", "direct")
	open("other.exe", "direct")
	p := config.NewProfile("x")
	p.Proxies = []config.Proxy{{ID: "p", Name: "P", Type: config.SOCKS5, Host: "127.0.0.1", Port: 1}}
	p.Rules = append(p.Rules, config.Rule{ID: "r", Name: "game", Enabled: true, Apps: []string{"game.exe"}, Action: config.Action{Type: config.ActionProxy, Target: "p"}})
	gen := e.Generation()
	if err := e.Apply(p); err != nil {
		t.Fatal(err)
	}
	if !closed["game.exe"] || closed["other.exe"] {
		t.Fatalf("closed %v", closed)
	}
	if e.Generation() == gen {
		t.Fatal("generation unchanged")
	}
	dst := Flow{Network: "tcp", Dst: netip.MustParseAddrPort("93.184.216.34:443")}
	dst.App.Name = "game.exe"
	if e.MayBypass(dst) {
		t.Fatal("proxied app may bypass")
	}
	dst.App.Name = "other.exe"
	if !e.MayBypass(dst) {
		t.Fatal("direct app may not bypass")
	}
}

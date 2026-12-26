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

// Connections through a proxy follow the rule's target and the proxy's own
// settings; a kill also reaches connections that are still being set up.
func TestApplyClosesOnRouteChange(t *testing.T) {
	e := New(logx.New(10))
	defer e.Close()
	p := config.NewProfile("x")
	p.Proxies = []config.Proxy{{ID: "a", Name: "Same name", Type: config.SOCKS5, Host: "127.0.0.1", Port: 1}, {ID: "b", Name: "Same name", Type: config.SOCKS5, Host: "127.0.0.1", Port: 2}}
	p.DefaultAction = config.Action{Type: config.ActionProxy, Target: "a"}
	apply := func() {
		t.Helper()
		if err := e.Apply(p); err != nil {
			t.Fatal(err)
		}
	}
	apply()
	open := func(target string) *Conn {
		c := e.Tracker.Open("tcp", "intercept", netip.MustParseAddrPort("10.0.0.2:5000"), netip.MustParseAddrPort("93.184.216.34:443"), 443, "app.exe", 1, "")
		if target != "" {
			c.SetTarget(target)
			e.Tracker.Route(c, "proxy", "", "", "Same name")
		}
		return c
	}
	c := open("a")
	apply()
	if c.killed.Load() {
		t.Fatal("unchanged profile closed a connection")
	}
	undecided := open("")
	p.DefaultAction.Target = "b"
	apply()
	if !c.killed.Load() || !undecided.killed.Load() {
		t.Fatal("connection survived a change of target")
	}
	c = open("b")
	p.Proxies[1].Port = 3
	apply()
	if !c.killed.Load() {
		t.Fatal("connection survived a change of the proxy")
	}
}

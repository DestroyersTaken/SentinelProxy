package service

import (
	"net"
	"slices"
	"testing"

	"github.com/DestroyersTaken/SentinelProxy/internal/config"
	"github.com/DestroyersTaken/SentinelProxy/internal/engine"
	"github.com/DestroyersTaken/SentinelProxy/internal/intercept"
)

type fakeCapture struct{ events *[]string }

func (f fakeCapture) Name() string           { return "fake" }
func (f fakeCapture) Stats() intercept.Stats { return intercept.Stats{} }
func (f fakeCapture) Close() error           { *f.events = append(*f.events, "close"); return nil }
func (f fakeCapture) Reconfigure(config.Settings) error {
	*f.events = append(*f.events, "reconfigure")
	return nil
}

// Switching profiles or changing settings while on must never stop the
// capture: in that gap apps would connect directly.
func TestRestartKeepsCapturing(t *testing.T) {
	var events []string
	real := startCapture
	startCapture = func(*engine.Engine, config.Settings) (intercept.Interceptor, error) {
		events = append(events, "start")
		return fakeCapture{&events}, nil
	}
	defer func() { startCapture = real }()

	a, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer a.Shutdown()
	p := a.GetProfile()
	p.Settings.LocalProxyListen = "127.0.0.1:0"
	if r := a.SaveProfile(p); !r.OK {
		t.Fatalf("%+v", r)
	}
	addr := a.SetRunning(true).LocalProxy.Detail

	if _, err := a.CreateProfile("Other", true); err != nil { // switches to it
		t.Fatal(err)
	}
	p = a.GetProfile()
	p.Settings.InterceptIPv6 = !p.Settings.InterceptIPv6
	r := a.SaveProfile(p)
	if !r.OK || !r.State.Capture.Active {
		t.Fatalf("%+v", r)
	}
	if want := []string{"start", "reconfigure", "reconfigure"}; !slices.Equal(events, want) {
		t.Fatalf("events %v, want %v", events, want)
	}
	if r.State.LocalProxy.Detail != addr {
		t.Fatal("local proxy was restarted without need")
	}
	p.Settings.LocalProxyListen = "localhost:0"
	if r := a.SaveProfile(p); !r.State.LocalProxy.Active || r.State.LocalProxy.Detail == addr {
		t.Fatalf("new listen address not applied: %+v", r.State.LocalProxy)
	}
	if c, err := net.Dial("tcp", addr); err == nil {
		c.Close()
		t.Fatal("old local proxy still listening")
	}
	a.SetRunning(false)
	if events[len(events)-1] != "close" {
		t.Fatalf("events %v", events)
	}
}

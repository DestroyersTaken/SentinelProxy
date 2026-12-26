//go:build windows

package intercept

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DestroyersTaken/SentinelProxy/internal/config"
	"github.com/DestroyersTaken/SentinelProxy/internal/engine"
	"github.com/DestroyersTaken/SentinelProxy/internal/logx"
	"github.com/DestroyersTaken/SentinelProxy/internal/proxy"
)

// Live leak test with the real WinDivert driver. Needs administrator rights,
// WinDivert next to the test binary and SENTINEL_LIVE=1 (CI does this).
//
// A child process plays the app and keeps talking to liveTarget. All of it
// is routed to a fake SOCKS5 proxy in this process, which never contacts the
// target. A second, lower-priority WinDivert handle sees every packet that
// really leaves the machine: any packet to the target is a leak.

const liveTarget = "1.1.1.1"

// TestLiveApp is the child process, not a test.
func TestLiveApp(t *testing.T) {
	if os.Getenv("SENTINEL_LIVE_APP") == "" {
		t.Skip("helper process")
	}
	go func() { // one long-lived connection, reopened whenever it breaks
		for {
			c, err := net.DialTimeout("tcp", liveTarget+":80", 2*time.Second)
			if err != nil {
				time.Sleep(20 * time.Millisecond)
				continue
			}
			for err == nil {
				_, err = c.Write([]byte("X"))
				time.Sleep(20 * time.Millisecond)
			}
			c.Close()
		}
	}()
	go func() { // short connections
		for {
			if c, err := net.DialTimeout("tcp", liveTarget+":80", 2*time.Second); err == nil {
				c.SetDeadline(time.Now().Add(time.Second))
				fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", liveTarget)
				if s, _ := bufio.NewReader(c).ReadString('\n'); strings.Contains(s, "299") {
					fmt.Println("PROXIED")
				}
				c.Close()
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	go func() { // UDP on one dual-stack socket
		u, _ := net.ListenUDP("udp", nil)
		for {
			u.WriteToUDP([]byte("leak?"), &net.UDPAddr{IP: net.ParseIP(liveTarget), Port: 9999})
			time.Sleep(10 * time.Millisecond)
		}
	}()
	io.Copy(io.Discard, os.Stdin) // until the parent closes the pipe or dies
}

func fakeProxy(t *testing.T) int {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				br := bufio.NewReader(c)
				br.ReadByte()
				if _, err := proxy.ServeSOCKS5(struct {
					io.Reader
					io.Writer
				}{br, c}, nil); err != nil {
					return
				}
				proxy.SOCKS5Reply(c, proxy.RepSuccess, proxy.Addr{Host: "0.0.0.0"})
				buf := make([]byte, 4096)
				for {
					n, err := br.Read(buf)
					if err != nil {
						return
					}
					if strings.HasPrefix(string(buf[:n]), "GET ") {
						io.WriteString(c, "HTTP/1.1 299 Proxied\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
						return
					}
				}
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestWindowsLiveNoLeaks(t *testing.T) {
	if os.Getenv("SENTINEL_LIVE") == "" {
		t.Skip("set SENTINEL_LIVE=1 to run")
	}
	if ok, why := available(); !ok {
		t.Fatal(why)
	}
	w, _ := loadWinDivert()
	spy, err := w.Open("outbound and not loopback and ip.DstAddr == "+liveTarget+" and (tcp or udp)", layerNetwork, -1000, flagSniff|flagRecvOnly)
	if err != nil {
		t.Fatal(err)
	}
	var tcpOut, udpOut atomic.Int64
	var first atomic.Value
	spyDone := make(chan struct{})
	go func() {
		defer close(spyDone)
		buf := make([]byte, 65535)
		var addr wdAddress
		for {
			n, err := spy.Recv(buf, &addr)
			if err != nil {
				return
			}
			p, _ := parsePacket(buf[:n])
			if p.proto == protoUDP {
				udpOut.Add(1)
			} else {
				tcpOut.Add(1)
			}
			first.CompareAndSwap(nil, fmt.Sprintf("%+v", p))
		}
	}()
	defer func() { spy.Shutdown(); <-spyDone; spy.Close() }()
	reset := func() { tcpOut.Store(0); udpOut.Store(0); first = atomic.Value{} }

	app := exec.Command(os.Args[0], "-test.run=^TestLiveApp$", "-test.v")
	app.Env = append(os.Environ(), "SENTINEL_LIVE_APP=1")
	stdin, _ := app.StdinPipe()
	stdout, _ := app.StdoutPipe()
	if err := app.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { stdin.Close(); app.Process.Kill(); app.Wait() }()
	var proxied atomic.Int64
	go func() {
		for sc := bufio.NewScanner(stdout); sc.Scan(); {
			if strings.Contains(sc.Text(), "PROXIED") {
				proxied.Add(1)
			}
		}
	}()

	// Control: without capture the spy must see the app's traffic.
	mustSee := func(when string) {
		t.Helper()
		reset()
		for end := time.Now().Add(5 * time.Second); tcpOut.Load() == 0 || udpOut.Load() == 0; time.Sleep(20 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%s: the spy saw no direct traffic (tcp %d, udp %d), so it could not detect leaks", when, tcpOut.Load(), udpOut.Load())
			}
		}
	}
	noLeak := func(when string) {
		t.Helper()
		if a, b := tcpOut.Load(), udpOut.Load(); a+b != 0 {
			t.Errorf("LEAK %s: %d TCP and %d UDP packets went direct, first %v", when, a, b, first.Load())
		}
		reset()
	}
	mustProxy := func(when string) {
		t.Helper()
		n := proxied.Load()
		for end := time.Now().Add(5 * time.Second); proxied.Load() < n+3; time.Sleep(20 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%s: app traffic does not reach the proxy", when)
			}
		}
	}
	mustSee("before start")

	eng := engine.New(logx.New(1000))
	defer eng.Close()
	direct := config.NewProfile("live")
	direct.Proxies = []config.Proxy{{ID: "p", Name: "fake", Type: config.SOCKS5, Host: "127.0.0.1", Port: fakeProxy(t)}}
	viaProxy := direct.Clone()
	viaProxy.Rules = append(viaProxy.Rules, config.Rule{ID: "app", Name: "app", Enabled: true, Apps: []string{exeName()}, Action: config.Action{Type: config.ActionProxy, Target: "p"}})
	apply := func(p *config.Profile) {
		t.Helper()
		if err := eng.Apply(p); err != nil {
			t.Fatal(err)
		}
	}
	apply(viaProxy)
	ic, err := Start(eng, viaProxy.Settings)
	if err != nil {
		t.Fatal(err)
	}
	defer ic.Close()
	t.Logf("relay port %d", ic.(*winInterceptor).nat.relayTCP)
	settle := func() { time.Sleep(300 * time.Millisecond); reset() } // packets already past us when the switch happened
	settle()
	mustProxy("after start")
	time.Sleep(time.Second)
	noLeak("after start, including connections opened before it")

	// Changing settings under load.
	s := viaProxy.Settings
	for i := 0; i < 20; i++ {
		s.InterceptIPv6 = !s.InterceptIPv6
		if i%5 == 4 {
			if s.DNS.Mode = config.DNSFakeIP; i%10 == 9 {
				s.DNS.Mode = config.DNSAuto
			}
		}
		if err := ic.Reconfigure(s); err != nil {
			t.Fatal(err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	mustProxy("after reconfiguring")
	noLeak("while reconfiguring")

	// Rules that allow direct, then not any more.
	apply(direct)
	mustSee("direct rule, while capturing")
	apply(viaProxy)
	settle()
	mustProxy("after the rule change")
	time.Sleep(time.Second)
	noLeak("after the rule change")

	begin := time.Now()
	eng.CloseConnections()
	ic.Close()
	if d := time.Since(begin); d > time.Second {
		t.Errorf("turning off took %v", d)
	} else {
		t.Logf("turned off in %v", d)
	}
	mustSee("after stop")
}

func exeName() string {
	return os.Args[0][strings.LastIndexAny(os.Args[0], `\/`)+1:]
}

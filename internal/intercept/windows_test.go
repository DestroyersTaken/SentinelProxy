//go:build windows

package intercept

import (
	"net"
	"testing"
	"time"
)

// Close must not wait for the housekeeping ticker: the service holds its
// lock meanwhile, which froze the whole UI for up to 10 seconds.
func TestCloseIsPrompt(t *testing.T) {
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	udpLn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	wi := &winInterceptor{tcpLn: tcpLn, udpLn: udpLn, nat: newNAT(Hooks{}, 1, 2), done: make(chan struct{})}
	wi.wg.Add(2)
	go wi.acceptTCP()
	go wi.serveUDP()
	go wi.gcLoop()
	time.Sleep(50 * time.Millisecond)
	start := time.Now()
	wi.Close()
	if d := time.Since(start); d > time.Second {
		t.Fatalf("Close took %v", d)
	}
}

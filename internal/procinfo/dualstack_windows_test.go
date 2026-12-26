//go:build windows

package procinfo

import (
	"net"
	"net/netip"
	"testing"
)

// Dual-stack UDP sockets are listed as [::]:port even for IPv4 traffic. If
// they are not found, app rules miss them and the traffic goes direct.
func TestOwnerOfDualStackUDP(t *testing.T) {
	u, err := net.ListenUDP("udp", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	port := u.LocalAddr().(*net.UDPAddr).AddrPort().Port()
	if pid, ok := PIDOfUDP(netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), port)); !ok || pid != Self {
		t.Fatalf("pid %d ok %v", pid, ok)
	}
}

//go:build windows

package sysproxy

import (
	"testing"

	"golang.org/x/sys/windows/registry"
)

// After a crash the registry still points at us. The next on/off cycle must
// not "restore" that dead address.
func TestDisableAfterCrash(t *testing.T) {
	real := key
	key = `Software\SentinelProxyTest`
	k, _, err := registry.CreateKey(registry.CURRENT_USER, key, registry.ALL_ACCESS)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { k.Close(); registry.DeleteKey(registry.CURRENT_USER, key); key = real }()

	cycle := func() uint64 {
		t.Helper()
		if err := Enable("127.0.0.1:9999"); err != nil {
			t.Fatal(err)
		}
		if err := Disable(); err != nil {
			t.Fatal(err)
		}
		v, _, err := k.GetIntegerValue("ProxyEnable")
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	k.SetStringValue("ProxyServer", "127.0.0.1:9999")
	k.SetDWordValue("ProxyEnable", 1)
	if cycle() != 0 {
		t.Error("system proxy still on after Disable")
	}
	// A proxy the user had before is still restored.
	k.SetStringValue("ProxyServer", "corp:8080")
	k.SetDWordValue("ProxyEnable", 1)
	if s := cycle(); s != 1 {
		t.Error("user's own proxy was not restored")
	}
	if s, _, _ := k.GetStringValue("ProxyServer"); s != "corp:8080" {
		t.Errorf("server = %q", s)
	}
}

package service

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

// Turning proxying off must end tunnels that are already open, not only
// refuse new ones.
func TestStopClosesOpenConnections(t *testing.T) {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()

	a, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer a.Shutdown()
	p := a.GetProfile()
	p.Settings.Intercept, p.Settings.SystemProxy = false, false
	p.Settings.LocalProxy, p.Settings.LocalProxyListen = true, "127.0.0.1:0"
	if r := a.SaveProfile(p); !r.OK {
		t.Fatalf("save: %+v", r)
	}
	st := a.SetRunning(true)
	if !st.LocalProxy.Active {
		t.Fatalf("local proxy: %+v", st.LocalProxy)
	}

	idle, err := net.Dial("tcp", st.LocalProxy.Detail) // no handshake yet
	if err != nil {
		t.Fatal(err)
	}
	defer idle.Close()
	c, err := net.Dial("tcp", st.LocalProxy.Detail)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %[1]s\r\n\r\n", echo.Addr())
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("connect: %v %+v", err, resp)
	}
	fmt.Fprint(c, "x")
	if b, err := br.ReadByte(); err != nil || b != 'x' {
		t.Fatalf("echo: %v %q", err, b)
	}

	if st := a.SetRunning(false); st.Running {
		t.Fatal("still running")
	}
	for name, conn := range map[string]net.Conn{"tunnel": c, "idle": idle} {
		conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, err := conn.Read(make([]byte, 1))
		if ne, ok := err.(net.Error); err == nil || ok && ne.Timeout() {
			t.Errorf("%s connection survived turning proxying off (%v)", name, err)
		}
	}
}

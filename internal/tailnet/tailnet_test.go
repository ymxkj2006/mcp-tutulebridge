package tailnet

import (
	"net"
	"testing"
)

func TestIsTailnetIP(t *testing.T) {
	for ip, want := range map[string]bool{
		"100.64.0.1": true, "100.72.145.85": true, "100.127.255.255": true,
		"100.128.0.1": false, "100.63.0.1": false, "127.0.0.1": false,
		"192.168.1.1": false, "8.8.8.8": false,
	} {
		if got := IsTailnetIP(net.ParseIP(ip)); got != want {
			t.Fatalf("%s got %v want %v", ip, got, want)
		}
	}
	if !IsTailnetAddr("100.72.145.85:1234") || IsTailnetAddr("1.2.3.4:1234") {
		t.Fatal("addr check")
	}
}

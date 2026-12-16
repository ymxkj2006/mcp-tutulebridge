//go:build windows

package tooldl

import "testing"

func TestParseProxyServer(t *testing.T) {
	if u := parseProxyServer("127.0.0.1:10808"); u == nil || u.Host != "127.0.0.1:10808" || u.Scheme != "http" {
		t.Fatalf("plain proxy %v", u)
	}
	if u := parseProxyServer("http=127.0.0.1:8080;https=127.0.0.1:10808"); u == nil || u.Host != "127.0.0.1:10808" {
		t.Fatalf("https proxy preferred %v", u)
	}
	if u := parseProxyServer(""); u != nil {
		t.Fatalf("empty proxy %v", u)
	}
}

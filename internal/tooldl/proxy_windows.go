//go:build windows

package tooldl

import (
	"net/http"
	"net/url"
	"strings"

	"golang.org/x/sys/windows/registry"
)

// systemProxyURL reads the WinINET system proxy (the one
// v2rayN/Clash set), which Go's env-only proxy handling misses.
// Without it, downloads direct-connect and can stall on
// networks where GitHub is only reachable through the proxy.
func systemProxyURL() *url.URL {
	k, err := registry.OpenKey(registry.CURRENT_USER,
		`Software\Microsoft\Windows\CurrentVersion\Internet Settings`,
		registry.QUERY_VALUE)
	if err != nil {
		return nil
	}
	defer k.Close()
	if enable, _, err := k.GetIntegerValue("ProxyEnable"); err != nil || enable == 0 {
		return nil
	}
	server, _, err := k.GetStringValue("ProxyServer")
	if err != nil || strings.TrimSpace(server) == "" {
		return nil
	}
	return parseProxyServer(server)
}

// parseProxyServer handles "127.0.0.1:10808" and the
// "http=host:port;https=host:port" form.
func parseProxyServer(server string) *url.URL {
	server = strings.TrimSpace(server)
	if strings.Contains(server, "=") {
		picked := ""
		for _, part := range strings.Split(server, ";") {
			kv := strings.SplitN(part, "=", 2)
			if len(kv) != 2 {
				continue
			}
			if strings.TrimSpace(kv[0]) == "https" {
				picked = strings.TrimSpace(kv[1])
				break
			}
			if strings.TrimSpace(kv[0]) == "http" && picked == "" {
				picked = strings.TrimSpace(kv[1])
			}
		}
		server = picked
	}
	if server == "" {
		return nil
	}
	if !strings.Contains(server, "://") {
		server = "http://" + server
	}
	u, err := url.Parse(server)
	if err != nil || u.Host == "" {
		return nil
	}
	return u
}

// httpClient prefers env proxy settings, then the Windows
// system proxy, then direct.
func httpClient() *http.Client {
	sys := systemProxyURL()
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = func(req *http.Request) (*url.URL, error) {
		if u, err := http.ProxyFromEnvironment(req); err != nil || u != nil {
			return u, err
		}
		return sys, nil
	}
	return &http.Client{Transport: tr}
}

package tailnet

import (
	"net"
	"sort"
	"strings"
)

// IsTailnetIP reports whether ip is in the Tailscale CGNAT range 100.64.0.0/10.
func IsTailnetIP(ip net.IP) bool {
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	return ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127
}

func IsTailnetAddr(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip := net.ParseIP(host)
	return ip != nil && IsTailnetIP(ip)
}

// Candidate is one local tailnet IPv4 address and its interface name.
type Candidate struct {
	IP        string `json:"ip"`
	Interface string `json:"interface"`
}

// Candidates lists local tailnet IPv4 addresses, Tailscale-named
// interfaces first. Addresses are taken from real interfaces only.
func Candidates() []Candidate {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []Candidate
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip != nil && IsTailnetIP(ip) {
				out = append(out, Candidate{IP: ip.String(), Interface: iface.Name})
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		return isTailscaleName(out[i].Interface) && !isTailscaleName(out[j].Interface)
	})
	return out
}

func isTailscaleName(name string) bool {
	return strings.Contains(strings.ToLower(name), "tailscale")
}

// DetectIP returns the preferred local tailnet IPv4 address, or "".
// The Tailscale interface wins over other CGNAT-range addresses.
func DetectIP() string {
	c := Candidates()
	if len(c) == 0 {
		return ""
	}
	return c[0].IP
}

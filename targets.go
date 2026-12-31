package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

func parseIPv4(s string) net.IP {
	ip := net.ParseIP(strings.TrimSpace(s))
	if ip == nil {
		return nil
	}
	return ip.To4()
}

func splitSpecs(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == ';' || unicode.IsSpace(r)
	})
}

func parsePorts(spec string) ([]int, error) {
	if strings.TrimSpace(spec) == "" {
		spec = defaultPorts
	}
	low := strings.ToLower(strings.TrimSpace(spec))
	set := map[int]bool{}
	if low == "all" || low == "-" {
		for p := 1; p <= 65535; p++ {
			set[p] = true
		}
	} else {
		for _, part := range strings.Split(spec, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			if strings.Contains(part, "-") {
				ab := strings.SplitN(part, "-", 2)
				a, err1 := strconv.Atoi(strings.TrimSpace(ab[0]))
				b, err2 := strconv.Atoi(strings.TrimSpace(ab[1]))
				if err1 != nil || err2 != nil || a < 1 || b > 65535 || a > b {
					return nil, fmt.Errorf("port range khong hop le: %q", part)
				}
				for p := a; p <= b; p++ {
					set[p] = true
				}
			} else {
				p, err := strconv.Atoi(part)
				if err != nil || p < 1 || p > 65535 {
					return nil, fmt.Errorf("port khong hop le: %q", part)
				}
				set[p] = true
			}
		}
	}
	if len(set) == 0 {
		return nil, fmt.Errorf("khong co port nao")
	}
	out := make([]int, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Ints(out)
	return out, nil
}

func parseTargets(specs []string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	add := func(host string) {
		if host == "" || seen[host] {
			return
		}
		seen[host] = true
		out = append(out, host)
	}

	for _, spec := range specs {
		for _, tok := range splitSpecs(spec) {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			// CIDR
			if strings.Contains(tok, "/") {
				hosts, err := expandCIDR(tok)
				if err != nil {
					return nil, err
				}
				for _, h := range hosts {
					add(h)
				}
				continue
			}
			// IPv4 đơn
			if ip := parseIPv4(tok); ip != nil {
				add(ip.String())
				continue
			}
			// Range: 192.168.2.1-192.168.2.254 hoặc 192.168.2.1-254
			if strings.Contains(tok, "-") {
				if hosts, ok := expandRange(tok); ok {
					for _, h := range hosts {
						add(h)
					}
					continue
				}
			}
			// Hostname (để nguyên, Dial sẽ resolve)
			if strings.ContainsAny(tok, " \t") {
				continue
			}
			add(tok)
		}
	}
	return out, nil
}

func expandCIDR(tok string) ([]string, error) {
	ip, ipnet, err := net.ParseCIDR(tok)
	if err != nil {
		return nil, fmt.Errorf("CIDR khong hop le: %q", tok)
	}
	ip4 := ip.To4()
	if ip4 == nil || ipnet.IP.To4() == nil {
		return nil, fmt.Errorf("chi ho tro IPv4 CIDR: %q", tok)
	}
	ones, bits := ipnet.Mask.Size()
	if bits != 32 {
		return nil, fmt.Errorf("CIDR khong hop le: %q", tok)
	}
	count := uint64(1) << uint(32-ones)
	if count > 1<<20 {
		return nil, fmt.Errorf("CIDR qua lon (%d host): %q - gioi han 1.048.576 host", count, tok)
	}
	start := binary.BigEndian.Uint32(ipnet.IP.To4())
	first, last := uint64(start), uint64(start)+count-1
	if ones < 31 {
		first++
		last--
	}
	out := make([]string, 0, last-first+1)
	for x := first; x <= last; x++ {
		b := make(net.IP, 4)
		binary.BigEndian.PutUint32(b, uint32(x))
		out = append(out, b.String())
	}
	return out, nil
}

func expandRange(tok string) ([]string, bool) {
	parts := strings.SplitN(tok, "-", 2)
	if len(parts) != 2 {
		return nil, false
	}
	left := strings.TrimSpace(parts[0])
	right := strings.TrimSpace(parts[1])
	start := parseIPv4(left)
	if start == nil {
		return nil, false
	}
	var end net.IP
	if ip := parseIPv4(right); ip != nil {
		end = ip
	} else if n, err := strconv.Atoi(right); err == nil && n >= 0 && n <= 255 {
		end = net.IPv4(start[0], start[1], start[2], byte(n)).To4()
	} else {
		return nil, false
	}
	s := binary.BigEndian.Uint32(start)
	e := binary.BigEndian.Uint32(end)
	if e < s {
		return nil, false
	}
	if uint64(e)-uint64(s) > 1<<20 {
		return nil, false
	}
	out := make([]string, 0, uint64(e)-uint64(s)+1)
	for x := uint64(s); x <= uint64(e); x++ {
		b := make(net.IP, 4)
		binary.BigEndian.PutUint32(b, uint32(x))
		out = append(out, b.String())
	}
	return out, true
}

func sanitizeLabel(s string) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
		if b.Len() >= 40 {
			break
		}
	}
	if b.Len() == 0 {
		return "scan"
	}
	return b.String()
}

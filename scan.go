package main

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

type TLSInfo struct {
	Subject   string `json:"subject"`
	Issuer    string `json:"issuer"`
	CN        string `json:"cn,omitempty"`
	Org       string `json:"org,omitempty"`
	NotBefore string `json:"not_before,omitempty"`
	NotAfter  string `json:"not_after,omitempty"`
}

type HTTPInfo struct {
	URL      string `json:"url"`
	FinalURL string `json:"final_url,omitempty"`
	Status   int    `json:"status"`
	Title    string `json:"title,omitempty"`
	Server   string `json:"server,omitempty"`
	Auth     string `json:"auth,omitempty"`
}

type Result struct {
	Host      string    `json:"host"`
	Port      int       `json:"port"`
	Service   string    `json:"service,omitempty"`
	PortGuess string    `json:"port_guess,omitempty"`
	Device    string    `json:"device,omitempty"`
	MAC       string    `json:"mac,omitempty"`
	Banner    string    `json:"banner,omitempty"`
	TLS       *TLSInfo  `json:"tls,omitempty"`
	HTTP      *HTTPInfo `json:"http,omitempty"`
}

type job struct {
	host string
	port int
}

// Các port sẽ thử HTTP/TLS (không chỉ dựa vào port chuẩn).
var webCandidates = map[int]bool{
	80: true, 443: true, 902: true, 3000: true, 5000: true, 7001: true,
	8000: true, 8008: true, 8080: true, 8081: true, 8088: true, 8443: true,
	8888: true, 9000: true, 9010: true, 9020: true, 9090: true, 9200: true,
	9443: true, 10250: true, 15672: true, 15671: true, 2375: true, 2376: true, 5984: true,
	2379: true, 6443: true, 5601: true, 8161: true,
}

// Port mà TLS là giao thức đầu tiên cần thử.
var tlsLikely = map[int]bool{
	443: true, 8443: true, 9443: true, 993: true, 995: true, 990: true,
	902: true, 636: true, 2376: true, 10250: true,
}

var portService = map[int]string{
	21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
	110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios", 143: "imap",
	161: "snmp", 389: "ldap", 445: "smb", 465: "smtps", 514: "syslog",
	587: "smtp", 631: "ipp", 636: "ldaps", 873: "rsync", 993: "imaps",
	995: "pop3s", 1080: "socks5", 1433: "mssql", 1521: "oracle",
	1883: "mqtt", 2049: "nfs", 2181: "zookeeper", 3306: "mysql",
	3389: "rdp", 5432: "postgresql", 5672: "amqp", 5900: "vnc", 2379: "etcd", 6443: "kubernetes",
	5601: "kibana", 15671: "rabbitmq-mgmt-tls",
	5984: "couchdb", 6379: "redis", 7001: "weblogic", 9042: "cassandra",
	9092: "kafka", 9200: "elasticsearch", 9300: "elasticsearch",
	11211: "memcached", 15672: "rabbitmq-mgmt", 27017: "mongodb",
	61616: "activemq-openwire", 8161: "activemq", 10250: "kubelet", 2375: "docker", 2376: "docker-tls",
}

var titleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

// scanPorts quét TCP connect với worker pool + rate limit. In port mở ngay khi thấy.
func scanPorts(cfg *Config, targets []string, ports []int) []Result {
	jobs := make(chan job, cfg.Threads*2)
	results := make(chan Result, cfg.Threads*2)

	var limiter <-chan time.Time
	if cfg.Rate > 0 {
		interval := time.Second / time.Duration(cfg.Rate)
		if interval < time.Nanosecond {
			interval = time.Nanosecond
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		limiter = ticker.C
	}

	var wg sync.WaitGroup
	for i := 0; i < cfg.Threads; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			dialer := &net.Dialer{Timeout: cfg.Timeout}
			for j := range jobs {
				if limiter != nil {
					<-limiter
				}
				addr := net.JoinHostPort(j.host, strconv.Itoa(j.port))
				for attempt := 0; attempt < 2; attempt++ {
					conn, err := dialer.Dial("tcp", addr)
					if err == nil {
						_ = conn.Close()
						results <- Result{Host: j.host, Port: j.port}
						break
					}
					// chi retry 1 lan khi timeout (mang chop chon), refused thi thoi
					if ne, ok := err.(net.Error); ok && ne.Timeout() && attempt == 0 {
						continue
					}
					break
				}
			}
		}()
	}

	go func() {
		for _, h := range targets {
			for _, p := range ports {
				jobs <- job{host: h, port: p}
			}
		}
		close(jobs)
		wg.Wait()
		close(results)
	}()

	var open []Result
	for r := range results {
		open = append(open, r)
		if !cfg.Silent {
			fmt.Printf("%s %s:%d open\n", green(cfg, "[+]"), r.Host, r.Port)
		}
	}
	return open
}

// enrichResults chạy fingerprint song song (giới hạn worker), in kết quả khi xong.
func enrichResults(cfg *Config, open []Result) []Result {
	workers := 32
	if len(open) < workers {
		workers = len(open)
	}
	if workers < 1 {
		return nil
	}
	in := make(chan Result)
	out := make(chan Result)

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for r := range in {
				rr := fingerprint(cfg, r)
				if rr.Device == "" {
					rr.Device = guessDevice(&rr)
				}
				if rr.Host != "127.0.0.1" && rr.Host != "::1" {
					rr.MAC = macFromARP(rr.Host)
					if v := vendorFromMAC(rr.MAC); v != "" && !deviceVendorRedundant(rr.Device, v) {
						if rr.Device == "" {
							rr.Device = v
						} else {
							rr.Device += " / " + v
						}
					}
				}
				out <- rr
			}
		}()
	}
	go func() {
		for _, r := range open {
			in <- r
		}
		close(in)
		wg.Wait()
		close(out)
	}()

	var enriched []Result
	for r := range out {
		enriched = append(enriched, r)
		if cfg.Silent {
			b, _ := json.Marshal(r)
			fmt.Println(string(b))
		} else {
			fmt.Println(formatResult(cfg, r))
		}
	}
	return enriched
}

func fingerprint(cfg *Config, r Result) Result {
	// Các service không cần probe sâu
	switch r.Port {
	case 445:
		r.Service = "smb"
		return r
	case 3389:
		r.Service = "rdp"
		if b, ti := rdpProbe(r.Host, r.Port, cfg.Timeout); b != "" || ti != nil {
			if b != "" {
				r.Banner = b
			}
			if ti != nil {
				r.TLS = ti
			}
		}
		return r
	case 135:
		r.Service = "msrpc"
		return r
	case 139:
		r.Service = "netbios"
		return r
	case 53:
		r.Service = "dns"
		return r
	case 1883:
		r.Service = "mqtt"
		return r
	case 161:
		if r.Service == "" {
			r.Service = "snmp"
		}
		return r
	case 1433:
		if r.Service == "" {
			r.Service = "mssql"
		}
		return r
	case 5432:
		if r.Service == "" {
			r.Service = "postgres"
		}
		return r
	case 27017:
		if r.Service == "" {
			r.Service = "mongodb"
		}
		return r
	case 9042:
		if r.Service == "" {
			r.Service = "cassandra"
		}
		return r
	case 9092:
		if r.Service == "" {
			r.Service = "kafka"
		}
		return r
	}

	if webCandidates[r.Port] {
		ti, hi := probeWeb(cfg, r.Host, r.Port)
		r.TLS = ti
		r.HTTP = hi
		if hi != nil {
			r.Service = "http"
			if strings.HasPrefix(strings.ToLower(hi.URL), "https://") || ti != nil {
				r.Service = "https"
			}
			return r
		}
		if ti != nil {
			r.Service = "tls"
			if r.Port == 902 {
				r.Service = "vmware-auth"
			}
			return r
		}
		// không phải HTTP/TLS -> thử banner thô
	}

	if r.Port == 902 {
		r.Service = "vmware-auth"
	}
	banner := grabBanner(cfg, r.Host, r.Port)
	if banner != "" {
		r.Banner = banner
	}
	if r.Service == "" {
		svc, confirmed := serviceFromBanner(r.Port, banner)
		r.Service = svc
		if !confirmed {
			if g, ok := portService[r.Port]; ok {
				r.PortGuess = g
			}
		}
	}
	// Port la (vd web UI chay port random): thu HTTP/TLS de khong bo sot.
	if r.Service == "unknown" {
		ti, hi := probeWeb(cfg, r.Host, r.Port)
		if hi != nil || ti != nil {
			r.TLS, r.HTTP = ti, hi
			r.Service = "http"
			if hi != nil && (ti != nil || strings.HasPrefix(strings.ToLower(hi.URL), "https://")) {
				r.Service = "https"
			} else if ti != nil && hi == nil {
				r.Service = "tls"
			}
			r.PortGuess = ""
		} else if svc, ok := probeRedis(cfg, r.Host, r.Port); ok {
			r.Service = svc
			r.PortGuess = ""
		}
	}
	return r
}

// probeRedis thu PING tren port chua xac dinh (redis cluster hay chay port la).
func probeRedis(cfg *Config, host string, port int) (string, bool) {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), cfg.Timeout)
	if err != nil {
		return "", false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(cfg.Timeout))
	if _, err := conn.Write([]byte("PING\r\n")); err != nil {
		return "", false
	}
	buf := make([]byte, 256)
	n, _ := conn.Read(buf)
	if n <= 0 {
		return "", false
	}
	reply := sanitizeBanner(buf[:n])
	if strings.HasPrefix(reply, "+PONG") || strings.HasPrefix(reply, "-NOAUTH") ||
		strings.HasPrefix(reply, "-ERR") || strings.HasPrefix(reply, "-WRONGPASS") {
		return "redis", true
	}
	return "", false
}

func probeWeb(cfg *Config, host string, port int) (*TLSInfo, *HTTPInfo) {
	if tlsLikely[port] {
		ti := tryTLS(cfg, host, port)
		hi := tryHTTP(cfg, "https", host, port)
		if hi == nil && ti == nil {
			hi = tryHTTP(cfg, "http", host, port)
		}
		return ti, hi
	}
	// Thử HTTP trước, nếu fail thì thử TLS/HTTPS.
	if hi := tryHTTP(cfg, "http", host, port); hi != nil {
		return nil, hi
	}
	ti := tryTLS(cfg, host, port)
	if ti == nil {
		return nil, nil
	}
	hi := tryHTTP(cfg, "https", host, port)
	return ti, hi
}

func tryTLS(cfg *Config, host string, port int) *TLSInfo {
	dialer := &net.Dialer{Timeout: cfg.Timeout}
	tlsCfg := &tls.Config{InsecureSkipVerify: true}
	if net.ParseIP(host) == nil {
		tlsCfg.ServerName = host
	}
	conn, err := tls.DialWithDialer(dialer, "tcp", net.JoinHostPort(host, strconv.Itoa(port)), tlsCfg)
	if err != nil {
		return nil
	}
	defer conn.Close()
	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return nil
	}
	c := state.PeerCertificates[0]
	return &TLSInfo{
		Subject:   c.Subject.String(),
		Issuer:    c.Issuer.String(),
		CN:        c.Subject.CommonName,
		Org:       strings.Join(c.Subject.Organization, ", "),
		NotBefore: c.NotBefore.Format("2006-01-02"),
		NotAfter:  c.NotAfter.Format("2006-01-02"),
	}
}

func tryHTTP(cfg *Config, scheme, host string, port int) *HTTPInfo {
	tr := &http.Transport{
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		DialContext:       (&net.Dialer{Timeout: cfg.WebTimeout}).DialContext,
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Timeout:   cfg.WebTimeout,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	base := fmt.Sprintf("%s://%s/", scheme, net.JoinHostPort(host, strconv.Itoa(port)))
	req, err := http.NewRequest(http.MethodGet, base, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; netprobe/"+version+")")
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	finalURL := base
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}
	return &HTTPInfo{
		URL:      base,
		FinalURL: finalURL,
		Status:   resp.StatusCode,
		Title:    extractTitle(body),
		Server:   resp.Header.Get("Server"),
		Auth:     resp.Header.Get("WWW-Authenticate"),
	}
}

func extractTitle(body []byte) string {
	m := titleRe.FindSubmatch(body)
	if len(m) < 2 {
		return ""
	}
	t := html.UnescapeString(string(m[1]))
	t = strings.Join(strings.Fields(t), " ")
	if len(t) > 120 {
		t = t[:120]
	}
	return t
}

func grabBanner(cfg *Config, host string, port int) string {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), cfg.Timeout)
	if err != nil {
		return ""
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(cfg.Timeout))
	switch port {
	case 6379:
		_, _ = conn.Write([]byte("PING\r\n"))
	case 11211:
		_, _ = conn.Write([]byte("version\r\n"))
	case 2181:
		_, _ = conn.Write([]byte("ruok\r\n"))
	}
	buf := make([]byte, 512)
	n, _ := conn.Read(buf)
	if n <= 0 {
		return ""
	}
	return sanitizeBanner(buf[:n])
}

func sanitizeBanner(b []byte) string {
	var sb strings.Builder
	for _, c := range b {
		switch {
		case c >= 32 && c < 127:
			sb.WriteByte(c)
		case c == '\n' || c == '\r' || c == '\t':
			sb.WriteByte(' ')
		default:
			sb.WriteByte('.')
		}
		if sb.Len() >= 200 {
			break
		}
	}
	return strings.TrimSpace(sb.String())
}

func serviceFromBanner(port int, banner string) (string, bool) {
	lb := strings.ToLower(banner)
	switch {
	case strings.HasPrefix(banner, "SSH-"):
		return "ssh", true
	case strings.Contains(lb, "mysql"):
		return "mysql", true
	case strings.HasPrefix(banner, "+PONG") || strings.HasPrefix(banner, "-NOAUTH") ||
		strings.HasPrefix(banner, "-WRONGPASS") || strings.HasPrefix(banner, "-ERR") ||
		strings.Contains(lb, "redis"):
		return "redis", true
	case strings.HasPrefix(banner, "VERSION "):
		return "memcached", true
	case strings.HasPrefix(banner, "+OK"):
		return "pop3", true
	case strings.HasPrefix(banner, "* OK"):
		return "imap", true
	case strings.Contains(banner, "RFB"):
		return "vnc", true
	case strings.HasPrefix(banner, "220"):
		if strings.Contains(lb, "smtp") {
			return "smtp", true
		}
		if strings.Contains(lb, "ftp") {
			return "ftp", true
		}
		if s, ok := portService[port]; ok {
			return s, true
		}
		return "ftp/smtp", true
	case strings.Contains(lb, "smtp"):
		return "smtp", true
	case strings.Contains(lb, "ftp"):
		return "ftp", true
	case strings.Contains(lb, "mongodb"):
		return "mongodb", true
	}
	return "unknown", false
}

func deviceVendorRedundant(device, vendor string) bool {
	if device == "" {
		return false
	}
	d := strings.ToLower(device)
	for _, tok := range strings.Split(strings.ToLower(vendor), "/") {
		tok = strings.TrimSpace(tok)
		if tok != "" && strings.Contains(d, tok) {
			return true
		}
	}
	return false
}

func guessDevice(r *Result) string {
	lb := strings.ToLower(r.Banner)
	if r.Service == "snmp" || strings.Contains(strings.ToLower(r.Service), "snmp") {
		switch {
		case strings.Contains(lb, "routeros"), strings.Contains(lb, "mikrotik"):
			return "MikroTik"
		case strings.Contains(lb, "cisco"):
			return "Cisco"
		case strings.Contains(lb, "huawei"):
			return "Huawei"
		case strings.Contains(lb, "zte"):
			return "ZTE"
		case strings.Contains(lb, "hikvision"):
			return "Hikvision"
		case strings.Contains(lb, "dahua"):
			return "Dahua"
		case strings.Contains(lb, "ezviz"):
			return "EZVIZ (camera/IoT)"
		case strings.Contains(lb, "synology"):
			return "Synology"
		case strings.Contains(lb, "ubiquiti"):
			return "Ubiquiti"
		case strings.Contains(lb, "tp-link"):
			return "TP-Link"
		case strings.Contains(lb, "linux"):
			return "Linux (SNMP)"
		case strings.Contains(lb, "windows"):
			return "Windows (SNMP)"
		}
	}
	if r.TLS != nil {
		s := strings.ToLower(r.TLS.Subject + " " + r.TLS.Issuer)
		switch {
		case strings.Contains(s, "ezviz"):
			return "EZVIZ (camera/IoT)"
		case strings.Contains(s, "hikvision"):
			return "Hikvision"
		case strings.Contains(s, "dahua"):
			return "Dahua"
		case strings.Contains(s, "vmware"):
			return "VMware"
		case strings.Contains(s, "zte"):
			return "ZTE"
		}
	}
	if r.HTTP != nil {
		server := strings.ToLower(r.HTTP.Server)
		auth := strings.ToLower(r.HTTP.Auth)
		title := strings.ToLower(r.HTTP.Title)
		switch {
		case strings.Contains(auth, "mxchip"), strings.Contains(server, "mysocket"):
			return "MXCHIP IoT"
		case strings.Contains(server, "airtunes"):
			return "Apple AirPlay"
		case strings.Contains(server, "zte"), strings.Contains(title, "h196"), strings.Contains(title, "zxhn"):
			return "ZTE device"
		case strings.Contains(server, "hikvision"), strings.Contains(title, "hikvision"):
			return "Hikvision"
		case strings.Contains(server, "dahua"), strings.Contains(title, "dahua"):
			return "Dahua"
		case strings.Contains(server, "goahead"):
			return "GoAhead embedded"
		}
	}
	if r.Port == 902 {
		return "VMware (auth daemon)"
	}
	return ""
}

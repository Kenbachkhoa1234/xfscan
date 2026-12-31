package main

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

type POCHit struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Name     string `json:"name"`
	Severity string `json:"severity"`
	Detail   string `json:"detail,omitempty"`
}

var dotenvRe = regexp.MustCompile(`(?m)^[A-Za-z_][A-Za-z0-9_]*=[^\r\n]+$`)
var memcachedVerRe = regexp.MustCompile(`STAT version (\S+)`)

func runPOCs(cfg *Config, results []Result, outdir string) []POCHit {
	var hits []POCHit
	if len(results) == 0 {
		return nil
	}
	client := &http.Client{
		Timeout: cfg.WebTimeout,
		Transport: &http.Transport{
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			DisableKeepAlives: true,
			DialContext:       (&net.Dialer{Timeout: cfg.WebTimeout}).DialContext,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	defer client.CloseIdleConnections()

	jobs := make(chan Result, len(results))
	for _, r := range results {
		jobs <- r
	}
	close(jobs)
	workers := 16
	if len(results) < workers {
		workers = len(results)
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for r := range jobs {
				hs := pocForResult(cfg, r, client)
				if len(hs) > 0 {
					mu.Lock()
					hits = append(hits, hs...)
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	sortPOCHits(hits)
	writePOCHits(cfg, outdir, hits)
	return hits
}

func sortPOCHits(hits []POCHit) {
	sev := map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
	sv := func(s string) int {
		if v, ok := sev[strings.ToLower(s)]; ok {
			return v
		}
		return 9
	}
	sort.SliceStable(hits, func(i, j int) bool {
		if sv(hits[i].Severity) != sv(hits[j].Severity) {
			return sv(hits[i].Severity) < sv(hits[j].Severity)
		}
		if hits[i].Host != hits[j].Host {
			return ipLess(hits[i].Host, hits[j].Host)
		}
		if hits[i].Port != hits[j].Port {
			return hits[i].Port < hits[j].Port
		}
		return hits[i].Name < hits[j].Name
	})
}

func writePOCHits(cfg *Config, outdir string, hits []POCHit) {
	if !cfg.Silent {
		for _, h := range hits {
			fmt.Printf("%s POC [%s] %s %s:%d %s\n", red(cfg, "[!]"), h.Severity, h.Name, h.Host, h.Port, h.Detail)
		}
	}
	if outdir == "" {
		return
	}
	if len(hits) == 0 {
		_ = os.WriteFile(filepath.Join(outdir, "poc_hits.txt"), []byte("khong co POC hit\n"), 0644)
		if !cfg.Silent {
			fmt.Printf("%s poc xong: 0 hit\n", cyan(cfg, "[*]"))
		}
		return
	}
	var sb strings.Builder
	txtPath := filepath.Join(outdir, "poc_hits.txt")
	nf, err := os.Create(filepath.Join(outdir, "poc_hits.ndjson"))
	var enc *json.Encoder
	if err == nil {
		defer nf.Close()
		enc = json.NewEncoder(nf)
	}
	for _, h := range hits {
		fmt.Fprintf(&sb, "[%s] %s %s:%d %s\n", h.Severity, h.Name, h.Host, h.Port, h.Detail)
		if enc != nil {
			_ = enc.Encode(h)
		}
	}
	_ = os.WriteFile(txtPath, []byte(sb.String()), 0644)
	if !cfg.Silent {
		fmt.Printf("%s poc xong: %d hit -> %s\n", cyan(cfg, "[*]"), len(hits), txtPath)
	}
}

func pocForResult(cfg *Config, r Result, client *http.Client) []POCHit {
	var hits []POCHit
	add := func(name, sev, detail string) {
		hits = append(hits, POCHit{Host: r.Host, Port: r.Port, Name: name, Severity: sev, Detail: detail})
	}
	svc := strings.ToLower(r.Service)
	port := r.Port
	lb := strings.ToLower(r.Banner)

	if strings.Contains(lb, "vsftpd 2.3.4") {
		add("vsftpd-2.3.4-backdoor", "high", "banner vsftpd 2.3.4 (backdoor)")
	}

	switch {
	case port == 6379 || svc == "redis":
		if h := pocRedis(r.Host, port, cfg.BruteTimeout); h != nil {
			hits = append(hits, *h)
		}
	case port == 27017 || svc == "mongodb":
		if ok, detail, _ := mongoNoAuth(r.Host, port, cfg.BruteTimeout); ok {
			add("mongodb-unauth", "high", detail)
		}
	case port == 11211 || svc == "memcached":
		body := tcpExchange(r.Host, port, "stats\r\n", cfg.WebTimeout, 8192)
		if strings.Contains(body, "STAT ") {
			detail := "memcached khong can auth"
			if m := memcachedVerRe.FindStringSubmatch(body); len(m) == 2 {
				detail += " version=" + m[1]
			}
			add("memcached-unauth", "high", detail)
		}
	case port == 2181 || svc == "zookeeper":
		body := tcpExchange(r.Host, port, "srvr\r\n", cfg.WebTimeout, 4096)
		if strings.Contains(body, "Zookeeper version:") {
			detail := "zookeeper khong can auth"
			for _, line := range strings.Split(body, "\n") {
				if strings.Contains(line, "Zookeeper version:") {
					detail = strings.TrimSpace(line)
					break
				}
			}
			add("zookeeper-unauth", "medium", detail)
		}
	case port == 2375 || svc == "docker":
		if h := pocDocker(client, r.Host, port); h != nil {
			hits = append(hits, *h)
		}
	case port == 2379 || svc == "etcd":
		st, body, err := httpGET(client, fmt.Sprintf("http://%s:%d/version", r.Host, port), 64*1024)
		if err == nil && st == 200 {
			var d struct {
				EtcdServer  string `json:"etcdserver"`
				EtcdCluster string `json:"etcdcluster"`
			}
			if json.Unmarshal(body, &d) == nil && d.EtcdServer != "" {
				add("etcd-unauth", "high", "etcd "+d.EtcdServer+" khong can auth")
			}
		}
	case port == 9200 || svc == "elasticsearch":
		st, body, err := httpGET(client, fmt.Sprintf("http://%s:%d/", r.Host, port), 256*1024)
		if err != nil || st == 400 {
			st, body, err = httpGET(client, fmt.Sprintf("https://%s:%d/", r.Host, port), 256*1024)
		}
		if err == nil && st == 200 {
			var d struct {
				ClusterName string `json:"cluster_name"`
				Version     struct {
					Number string `json:"number"`
				} `json:"version"`
			}
			if json.Unmarshal(body, &d) == nil && (d.Version.Number != "" || d.ClusterName != "") {
				detail := "cluster=" + d.ClusterName
				if d.Version.Number != "" {
					detail += " version=" + d.Version.Number
				}
				add("elasticsearch-unauth", "high", detail)
			}
		}
	case port == 5984 || svc == "couchdb":
		st, body, err := httpGET(client, fmt.Sprintf("http://%s:%d/_all_dbs", r.Host, port), 256*1024)
		if err == nil && st == 200 {
			var dbs []string
			if json.Unmarshal(body, &dbs) == nil {
				add("couchdb-unauth", "high", fmt.Sprintf("couchdb khong can auth (%d db)", len(dbs)))
			}
		}
	case port == 15672 || port == 15671 || svc == "rabbitmq-mgmt" || svc == "rabbitmq":
		if ok, detail, _ := rabbitNoAuth(r.Host, port, cfg.BruteTimeout); ok {
			add("rabbitmq-mgmt-unauth", "high", detail)
		}
	case port == 1883 || svc == "mqtt":
		if ok, detail, _ := mqttNoAuth(r.Host, port, cfg.BruteTimeout); ok {
			add("mqtt-anonymous", "medium", detail)
		}
	case port == 9042 || svc == "cassandra":
		if ok, detail, _ := cassandraNoAuth(r.Host, port, cfg.BruteTimeout); ok {
			add("cassandra-unauth", "high", detail)
		}
	case port == 9092 || svc == "kafka":
		if ok, detail, _ := kafkaNoAuth(r.Host, port, cfg.BruteTimeout); ok {
			add("kafka-noauth", "medium", detail)
		}
	case port == 5601 || svc == "kibana":
		if h := pocKibana(client, r.Host, port); h != nil {
			hits = append(hits, *h)
		}
	case port == 9000:
		if h := pocMinio(client, r.Host, port); h != nil {
			hits = append(hits, *h)
		}
	case port == 10250 || svc == "kubelet":
		st, body, err := httpGET(client, fmt.Sprintf("https://%s:%d/pods", r.Host, port), 512*1024)
		if err == nil && st == 200 && strings.Contains(string(body), `"items"`) {
			add("kubelet-unauth", "critical", "kubelet /pods khong can auth")
		}
	case port == 5900 || svc == "vnc":
		if ok, detail, _ := vncNoAuth(r.Host, port, cfg.BruteTimeout); ok {
			add("vnc-noauth", "high", detail)
		}
	case port == 21 || svc == "ftp":
		if detail, ok := pocFTPAnon(r.Host, port, cfg.BruteTimeout); ok {
			add("ftp-anonymous", "medium", detail)
		}
	case port == 8161 || svc == "activemq":
		if ok, detail, _ := activemqNoAuth(r.Host, port, cfg.BruteTimeout); ok {
			add("activemq-unauth", "high", detail)
		}
	case port == 5000:
		if h := pocDockerRegistry(client, r.Host, port); h != nil {
			hits = append(hits, *h)
		}
	}

	if r.HTTP != nil {
		hits = append(hits, pocWebChecks(cfg, client, r)...)
	}
	return hits
}

func pocRedis(host string, port int, timeout time.Duration) *POCHit {
	conn, err := dialTimeout(host, port, timeout)
	if err != nil {
		return nil
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout + 2*time.Second))
	rd := bufio.NewReader(conn)
	reply, err := redisCommand(conn, rd, "PING")
	if err != nil || !strings.HasPrefix(reply, "+PONG") {
		return nil
	}
	detail := "PING khong can auth"
	if info, err := redisCommand(conn, rd, "INFO", "server"); err == nil {
		info = strings.TrimPrefix(info, "$")
		for _, line := range strings.Split(info, "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "redis_version:") {
				detail += " " + line
				break
			}
		}
	}
	return &POCHit{Host: host, Port: port, Name: "redis-unauth", Severity: "high", Detail: detail}
}

func tcpExchange(host string, port int, req string, timeout time.Duration, max int) string {
	conn, err := dialTimeout(host, port, timeout)
	if err != nil {
		return ""
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if req != "" {
		if _, err := conn.Write([]byte(req)); err != nil {
			return ""
		}
	}
	buf := make([]byte, max)
	var out []byte
	for len(out) < max {
		n, err := conn.Read(buf)
		if n > 0 {
			out = append(out, buf[:n]...)
		}
		if err != nil {
			break
		}
		if len(out) > 0 {
			break
		}
	}
	return string(out)
}

func pocHTTP(client *http.Client, u string) *POCHit { return nil }

func httpGET(client *http.Client, u string, limit int64) (int, []byte, error) {
	return httpGETUA(client, u, "Mozilla/5.0 (compatible; netprobe/"+version+")", limit)
}

func httpGETUA(client *http.Client, u, ua string, limit int64) (int, []byte, error) {
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("User-Agent", ua)
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, limit))
	return resp.StatusCode, body, nil
}

func pocKibana(client *http.Client, host string, port int) *POCHit {
	u := fmt.Sprintf("http://%s:%d/api/status", host, port)
	st, body, err := httpGET(client, u, 512*1024)
	if err != nil || st != 200 {
		return nil
	}
	var d struct {
		Version struct {
			Number string `json:"number"`
		} `json:"version"`
		Status struct {
			Overall struct {
				Level string `json:"level"`
			} `json:"overall"`
		} `json:"status"`
	}
	if json.Unmarshal(body, &d) != nil || d.Version.Number == "" {
		return nil
	}
	detail := "kibana " + d.Version.Number
	if d.Status.Overall.Level != "" {
		detail += " status=" + d.Status.Overall.Level
	}
	return &POCHit{Host: host, Port: port, Name: "kibana-unauth", Severity: "high", Detail: detail}
}

func pocDockerRegistry(client *http.Client, host string, port int) *POCHit {
	u := fmt.Sprintf("http://%s:%d/v2/_catalog", host, port)
	st, body, err := httpGET(client, u, 512*1024)
	if err != nil || st != 200 {
		return nil
	}
	var d struct {
		Repositories []string `json:"repositories"`
	}
	if json.Unmarshal(body, &d) != nil || d.Repositories == nil {
		return nil
	}
	repos := "0 repo"
	if len(d.Repositories) > 0 {
		repos = fmt.Sprintf("%d repo: %s", len(d.Repositories), strings.Join(d.Repositories, ","))
		if len(repos) > 120 {
			repos = repos[:120] + "..."
		}
	}
	return &POCHit{Host: host, Port: port, Name: "docker-registry-unauth", Severity: "high",
		Detail: "registry /v2/_catalog khong can auth (" + repos + ")"}
}

func pocMinio(client *http.Client, host string, port int) *POCHit {
	u := fmt.Sprintf("http://%s:%d/", host, port)
	st, body, err := httpGET(client, u, 256*1024)
	if err != nil || st != 200 {
		return nil
	}
	if strings.Contains(string(body), "ListAllMyBucketsResult") {
		return &POCHit{Host: host, Port: port, Name: "minio-unauth", Severity: "high",
			Detail: "minio S3 cho list buckets khong can auth"}
	}
	return nil
}

func pocDocker(client *http.Client, host string, port int) *POCHit {
	u := fmt.Sprintf("http://%s:%d/version", host, port)
	st, body, err := httpGET(client, u, 64*1024)
	if err != nil || st != 200 {
		return nil
	}
	var d struct {
		Version    string `json:"Version"`
		APIVersion string `json:"ApiVersion"`
	}
	if json.Unmarshal(body, &d) != nil || d.Version == "" {
		return nil
	}
	return &POCHit{Host: host, Port: port, Name: "docker-api-unauth", Severity: "critical",
		Detail: "docker " + d.Version + " api " + d.APIVersion}
}

func pocFTPAnon(host string, port int, timeout time.Duration) (string, bool) {
	conn, err := dialTimeout(host, port, timeout)
	if err != nil {
		return "", false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout + 2*time.Second))
	rd := bufio.NewReader(conn)
	code, _, err := ftpReadReply(rd)
	if err != nil || code != 220 {
		return "", false
	}
	if _, err := conn.Write([]byte("USER anonymous\r\n")); err != nil {
		return "", false
	}
	if _, _, err := ftpReadReply(rd); err != nil {
		return "", false
	}
	if _, err := conn.Write([]byte("PASS netprobe@\r\n")); err != nil {
		return "", false
	}
	code, _, err = ftpReadReply(rd)
	if err != nil {
		return "", false
	}
	if code == 230 {
		return "anonymous login thanh cong", true
	}
	return "", false
}

func pocWebChecks(cfg *Config, client *http.Client, r Result) []POCHit {
	var hits []POCHit
	base := r.HTTP.URL
	if base == "" {
		return nil
	}
	if !strings.HasSuffix(base, "/") {
		base += "/"
	}
	add := func(name, sev, detail string) {
		hits = append(hits, POCHit{Host: r.Host, Port: r.Port, Name: name, Severity: sev, Detail: detail})
	}
	checkMarkers := func(path, name, sev string, markers ...string) {
		u := base + path
		st, body, err := httpGET(client, u, 512*1024)
		if err != nil || st != 200 || len(body) == 0 {
			return
		}
		lb := strings.ToLower(string(body))
		for _, m := range markers {
			if strings.Contains(lb, strings.ToLower(m)) {
				add(name, sev, u)
				return
			}
		}
	}

	checkMarkers(".git/config", "git-exposure", "medium", "[core]")
	checkMarkers("actuator/env", "spring-actuator-env", "high", `"propertysources"`)
	checkMarkers("server-status", "apache-server-status", "medium", "apache server status")
	checkMarkers("phpinfo.php", "phpinfo-exposure", "medium", "phpinfo()")
	checkMarkers("swagger-ui.html", "swagger-exposure", "low", `"swagger"`, `"openapi"`)
	checkMarkers("swagger/index.html", "swagger-exposure", "low", `"swagger"`, `"openapi"`)
	checkMarkers("v2/api-docs", "swagger-exposure", "low", `"swagger"`, `"openapi"`)
	checkMarkers("debug/pprof/", "pprof-exposure", "low", "types of profiles available")
	checkMarkers("ISAPI/System/deviceInfo", "hikvision-isapi-unauth", "high", "<deviceinfo", "<devicename")
	checkMarkers("cgi-bin/magicBox.cgi?action=getDeviceType", "dahua-cgi-unauth", "medium", "devicetype=")
	checkMarkers("WEB-INF/web.xml", "webxml-exposure", "high", "<web-app")
	checkMarkers("server-info", "apache-server-info", "low", "apache server information")
	checkMarkers("nginx_status", "nginx-status", "low", "active connections:")
	checkMarkers("debug/vars", "expvar-exposure", "medium", `"memstats"`, `"cmdline"`)
	checkMarkers("jolokia/version", "jolokia-exposure", "medium", `"agenttype"`)
	checkMarkers("manager/html", "tomcat-manager", "medium", "tomcat web application manager")
	checkMarkers("solr/admin/info/system", "solr-unauth", "high", "solr-spec-version")
	checkMarkers("actuator/gateway/routes", "spring-gateway-routes", "high", `"predicate"`, `"route_id"`)
	checkMarkers("phpmyadmin/", "phpmyadmin-exposure", "medium", "phpmyadmin")
	checkMarkers("adminer.php", "adminer-exposure", "medium", "adminer")
	checkMarkers("cgi-bin/luci/", "openwrt-luci", "low", "lua configuration interface", "luci-static")
	checkMarkers("metrics", "prometheus-metrics", "low", "go_gc_duration_seconds", "process_cpu_seconds", "node_cpu_seconds_total")

	// .env check rieng (tranh false positive voi trang HTML)
	if st, body, err := httpGET(client, base+".env", 256*1024); err == nil && st == 200 && len(body) > 0 {
		lb := strings.ToLower(string(body))
		if !strings.Contains(lb, "<html") && !strings.Contains(lb, "<!doctype") && len(dotenvRe.FindAll(body, 64)) >= 2 {
			add("dotenv-exposure", "high", base+".env")
		}
	}

	// .DS_Store
	if st, body, err := httpGET(client, base+".DS_Store", 64*1024); err == nil && st == 200 &&
		len(body) >= 8 && strings.Contains(string(body), "Bud1") {
		add("ds-store-exposure", "low", base+".DS_Store")
	}

	// backup zip / sql dump
	for _, name := range []string{"backup.zip", "www.zip", "db.sql", "backup.sql"} {
		u := base + name
		st, body, err := httpGET(client, u, 512*1024)
		if err != nil || st != 200 || len(body) < 16 {
			continue
		}
		if name == "backup.zip" || name == "www.zip" {
			if body[0] == 'P' && body[1] == 'K' {
				add("backup-exposure", "high", u)
			}
		} else {
			lb := strings.ToLower(string(body))
			if !strings.Contains(lb, "<html") && (strings.Contains(lb, "create table") || strings.Contains(lb, "insert into")) {
				add("sql-dump-exposure", "high", u)
			}
		}
	}

	server := ""
	if r.HTTP != nil {
		server = r.HTTP.Server
	}
	// Apache 2.4.49/2.4.50 path traversal (CVE-2021-41773)
	if strings.Contains(server, "Apache/2.4.49") || strings.Contains(server, "Apache/2.4.50") {
		u := base + "cgi-bin/.%2e/.%2e/.%2e/.%2e/etc/passwd"
		if st, body, err := httpGET(client, u, 64*1024); err == nil && st == 200 && strings.Contains(string(body), "root:x:") {
			add("cve-2021-41773", "critical", u)
		}
	}
	// Shellshock (CVE-2014-6271) - echo marker, khong tac dong gi
	if strings.Contains(server, "Apache") {
		ua := "() { :;}; echo; echo NETPROBE_SHOCK"
		for _, path := range []string{"cgi-bin/status", "cgi-bin/test.cgi", "cgi-bin/printenv"} {
			u := base + path
			st, body, err := httpGETUA(client, u, ua, 64*1024)
			if err == nil && st == 200 && strings.Contains(string(body), "NETPROBE_SHOCK") {
				add("cve-2014-6271", "critical", u)
			}
		}
	}
	return hits
}

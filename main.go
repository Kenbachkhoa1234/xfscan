package main

import (
	"bufio"
	"flag"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

const version = "0.5.0"

// Default ports: nhóm port phổ biến + port thiết bị (cam/IoT/router).
const defaultPorts = "21,22,23,25,53,80,110,111,135,139,143,161,389,443,445,465,514,587,631,636,873,993,995,1080,1433,1521,1883,2049,2181,2375,2376,2379,3000,5601,3306,3389,5000,5432,5672,5900,5984,6379,6443,7001,8000,8008,8080,8081,8088,8443,8888,8161,9000,9010,9020,9042,9090,9092,9200,9300,10250,11211,15671,15672,27017,61616"

type Config struct {
	Host       string
	HostFile   string
	Exclude    string
	URL        string
	Ports      string
	Threads    int
	Timeout    time.Duration
	WebTimeout time.Duration
	Rate       int
	OutBase    string
	Format     string
	Silent     bool
	NoColor    bool
	NoFollow   bool
	Tools      string
	Wordlist   string
	NucleiTags string

	POC bool

	Brute         bool
	BruteUsers    string
	BrutePasses   string
	BruteThreads  int
	BruteRate     int
	BruteMax      int
	BruteTimeout  time.Duration
	BruteServices string
}

func usage() {
	fmt.Fprintf(os.Stderr, `netprobe %s - recon + brute + auto follow-up (tu viet)

Usage:
  netprobe -h <target> [flags]
  netprobe -hf targets.txt [flags]
  netprobe -u https://192.168.2.4:8443 [flags]
  netprobe -h 192.168.2.0/24 -eh 192.168.2.216 [flags]

Flags:
`, version)
	flag.PrintDefaults()
}

func main() {
	cfg := &Config{}
	showVersion := flag.Bool("version", false, "in phien ban")
	flag.StringVar(&cfg.Host, "h", "", "target: IP, CIDR, range, hostname, danh sach cach nhau dau phay")
	flag.StringVar(&cfg.HostFile, "hf", "", "file chua target (moi dong 1 target, ho tro # comment)")
	flag.StringVar(&cfg.Exclude, "eh", "", "host/CIDR loai tru, vd 192.168.2.216 (khong quet)")
	flag.StringVar(&cfg.URL, "u", "", "URL web (vd http://192.168.2.4:8443) - tu them host/port va web follow-up")
	flag.StringVar(&cfg.Ports, "p", defaultPorts, "ports: 22,80,443 | 1-1000 | all")
	flag.IntVar(&cfg.Threads, "t", 600, "so worker quet port")
	timeoutSec := flag.Int("time", 3, "timeout ket noi TCP (giay)")
	webSec := flag.Int("wt", 5, "timeout HTTP/TLS (giay)")
	flag.IntVar(&cfg.Rate, "rate", 0, "gioi han ket noi/giay (0 = khong gioi han)")
	flag.StringVar(&cfg.OutBase, "o", "netprobe_out", "thu muc output")
	flag.StringVar(&cfg.Format, "f", "txt", "dinh dang result: txt|ndjson")
	flag.BoolVar(&cfg.Silent, "silent", false, "chi in ket qua (NDJSON), khong banner/log")
	flag.BoolVar(&cfg.NoColor, "nocolor", false, "tat mau ANSI")
	flag.BoolVar(&cfg.NoFollow, "nofollow", false, "khong tu chay nmap/nuclei/ffuf/nxc")
	flag.StringVar(&cfg.Tools, "tools", "nmap,nuclei,ffuf,nxc", "tool ngoai duoc phep auto chay")
	flag.StringVar(&cfg.Wordlist, "wordlist", "", "wordlist cho ffuf")
	flag.StringVar(&cfg.NucleiTags, "nuclei-tags", "hikvision,ezviz,camera,nvr,dvr,iot,exposure,config", "tags cho nuclei")

	poc := flag.Bool("poc", true, "chay POC/check exposure noi bo (redis/mongo/es/memcached/actuator/.git/.env...)")
	flag.BoolVar(&cfg.Brute, "brute", false, "thu credential: ssh,redis,smb,mysql,postgres,mssql,mongodb,ldap,smtp,pop3,imap,snmp,mqtt,kafka,cassandra,rabbitmq,activemq,elasticsearch,rdp,ftp,telnet,vnc,web")
	flag.StringVar(&cfg.BruteUsers, "bu", "", "user list cho brute: file hoac 'root,admin' (default built-in)")
	flag.StringVar(&cfg.BrutePasses, "bp", "", "pass list cho brute: file hoac 'admin,123456' (default built-in)")
	flag.IntVar(&cfg.BruteThreads, "bt", 8, "so worker brute")
	flag.IntVar(&cfg.BruteRate, "brate", 20, "gioi han attempt/giay cho brute (0 = khong gioi han)")
	flag.IntVar(&cfg.BruteMax, "bmax", 200, "so attempt toi da moi host:port (0 = khong gioi han)")
	btSec := flag.Int("btime", 5, "timeout moi attempt brute (giay)")
	flag.StringVar(&cfg.BruteServices, "bsvc", "ssh,redis,smb,mysql,postgres,mssql,mongodb,ldap,smtp,pop3,imap,snmp,mqtt,kafka,cassandra,rabbitmq,activemq,elasticsearch,rdp,ftp,telnet,vnc", "service brute duoc phep ('all' = them ca web basic)")
	flag.Usage = usage
	flag.Parse()

	if *showVersion {
		fmt.Println("netprobe", version)
		return
	}
	cfg.POC = *poc

	cfg.Timeout = time.Duration(*timeoutSec) * time.Second
	cfg.WebTimeout = time.Duration(*webSec) * time.Second
	cfg.BruteTimeout = time.Duration(*btSec) * time.Second
	if cfg.BruteTimeout <= 0 {
		cfg.BruteTimeout = 5 * time.Second
	}
	if cfg.BruteThreads < 1 {
		cfg.BruteThreads = 1
	}
	if cfg.Threads < 1 {
		cfg.Threads = 1
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 3 * time.Second
	}
	if cfg.WebTimeout <= 0 {
		cfg.WebTimeout = 5 * time.Second
	}
	if cfg.Format != "txt" && cfg.Format != "ndjson" {
		fmt.Fprintln(os.Stderr, "loi: -f chi nhan txt hoac ndjson")
		os.Exit(1)
	}

	// ---- gom target specs ----
	var specs []string
	if cfg.Host != "" {
		specs = append(specs, cfg.Host)
	}
	specs = append(specs, flag.Args()...)
	if cfg.HostFile != "" {
		lines, err := readLines(cfg.HostFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, "loi doc -hf:", err)
			os.Exit(1)
		}
		specs = append(specs, lines...)
	}

	ports, err := parsePorts(cfg.Ports)
	if err != nil {
		fmt.Fprintln(os.Stderr, "loi -p:", err)
		os.Exit(1)
	}

	seedURL := ""
	if cfg.URL != "" {
		u, err := url.Parse(cfg.URL)
		if err != nil || u.Hostname() == "" {
			fmt.Fprintln(os.Stderr, "loi -u: URL khong hop le")
			os.Exit(1)
		}
		seedURL = cfg.URL
		specs = append(specs, u.Hostname())
		p := 80
		if strings.EqualFold(u.Scheme, "https") {
			p = 443
		}
		if ps := u.Port(); ps != "" {
			n, err := strconv.Atoi(ps)
			if err != nil || n < 1 || n > 65535 {
				fmt.Fprintln(os.Stderr, "loi -u: port khong hop le")
				os.Exit(1)
			}
			p = n
		}
		if !containsInt(ports, p) {
			ports = append(ports, p)
			sort.Ints(ports)
		}
	}

	if len(specs) == 0 {
		usage()
		os.Exit(1)
	}
	targets, err := parseTargets(specs)
	if err != nil {
		fmt.Fprintln(os.Stderr, "loi target:", err)
		os.Exit(1)
	}
	if len(targets) == 0 {
		fmt.Fprintln(os.Stderr, "loi: khong co target hop le")
		os.Exit(1)
	}
	if cfg.Exclude != "" {
		ex, err := parseTargets([]string{cfg.Exclude})
		if err != nil {
			fmt.Fprintln(os.Stderr, "loi -eh:", err)
			os.Exit(1)
		}
		skip := map[string]bool{}
		for _, h := range ex {
			skip[h] = true
		}
		kept := targets[:0]
		for _, h := range targets {
			if !skip[h] {
				kept = append(kept, h)
			}
		}
		targets = kept
		if len(targets) == 0 {
			fmt.Fprintln(os.Stderr, "loi: tat ca target bi loai tru boi -eh")
			os.Exit(1)
		}
	}

	// ---- banner / config ----
	label := "scan"
	if cfg.Host != "" {
		label = sanitizeLabel(cfg.Host)
	} else if len(targets) > 0 {
		label = sanitizeLabel(targets[0])
	}
	outdir := filepath.Join(cfg.OutBase, "netprobe_"+label+"_"+time.Now().Format("20060102_150405"))
	if err := os.MkdirAll(outdir, 0755); err != nil {
		fmt.Fprintln(os.Stderr, "loi tao thu muc output:", err)
		os.Exit(1)
	}

	if !cfg.Silent {
		printBanner(cfg)
		fmt.Printf("%s targets=%d ports=%d threads=%d timeout=%s rate=%d out=%s\n",
			cyan(cfg, "[*]"), len(targets), len(ports), cfg.Threads, cfg.Timeout, cfg.Rate, outdir)
		if cfg.Rate == 0 {
			fmt.Printf("%s rate=0 (khong gioi han)\n", cyan(cfg, "[*]"))
		}
	}

	// ---- stage 1: port scan ----
	open := scanPorts(cfg, targets, ports)
	if containsInt(ports, 161) {
		open = append(open, discoverSNMP(cfg, targets)...)
	}
	if len(open) == 0 {
		fmt.Fprintln(os.Stderr, "khong tim thay port mo")
		writeSummary(cfg, outdir, nil, 0, 0, nil, nil)
		return
	}

	// ---- stage 2: fingerprint ----
	results := enrichResults(cfg, open)
	sort.Slice(results, func(i, j int) bool {
		if results[i].Host != results[j].Host {
			return ipLess(results[i].Host, results[j].Host)
		}
		return results[i].Port < results[j].Port
	})

	ndjsonPath, txtPath, err := writeResults(cfg, outdir, results)
	if err != nil {
		fmt.Fprintln(os.Stderr, "loi ghi result:", err)
	}

	webCount := 0
	for _, r := range results {
		if r.HTTP != nil {
			webCount++
		}
	}
	if !cfg.Silent {
		fmt.Printf("\n%s hosts=%d open_ports=%d web=%d\n", green(cfg, "[*]"), countHosts(results), len(results), webCount)
		fmt.Printf("%s result: %s\n", cyan(cfg, "[*]"), strings.Join(nonEmpty(ndjsonPath, txtPath), "  |  "))
	}

	// ---- stage 3: POC noi bo ----
	var pocs []POCHit
	if cfg.POC {
		pocs = runPOCs(cfg, results, outdir)
	}

	// ---- stage 4: brute (neu bat) ----
	var hits []BruteHit
	if cfg.Brute {
		hits = runBrute(cfg, results, outdir)
	}

	// ---- stage 5: auto follow-up ----
	if !cfg.NoFollow {
		runFollowups(cfg, results, seedURL, outdir)
	}

	// summary + report
	writeSummary(cfg, outdir, results, countHosts(results), webCount, hits, pocs)
	writeReport(cfg, outdir, results, countHosts(results), webCount, hits, pocs)
}

func readLines(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var lines []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lines = append(lines, line)
	}
	return lines, sc.Err()
}

func nonEmpty(vals ...string) []string {
	var out []string
	for _, v := range vals {
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}

func countHosts(results []Result) int {
	seen := map[string]bool{}
	for _, r := range results {
		seen[r.Host] = true
	}
	return len(seen)
}

func containsInt(xs []int, v int) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}

func ipLess(a, b string) bool {
	ia, ib := parseIPv4(a), parseIPv4(b)
	if ia != nil && ib != nil {
		for k := 0; k < 4; k++ {
			if ia[k] != ib[k] {
				return ia[k] < ib[k]
			}
		}
		return false
	}
	return a < b
}

package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

type followupCtx struct {
	cfg       *Config
	outdir    string
	results   []Result
	byHost    map[string][]int
	webURLs   []string
	seenURL   map[string]bool
	files     []string
	available map[string]bool
}

func runFollowups(cfg *Config, results []Result, seedURL, outdir string) {
	fc := &followupCtx{
		cfg:       cfg,
		outdir:    outdir,
		results:   results,
		byHost:    map[string][]int{},
		seenURL:   map[string]bool{},
		available: map[string]bool{},
	}
	allowed := map[string]bool{}
	for _, t := range splitSpecs(cfg.Tools) {
		allowed[strings.ToLower(t)] = true
	}
	for _, t := range []string{"nmap", "nuclei", "ffuf", "nxc"} {
		if allowed[t] && commandExists(t) {
			fc.available[t] = true
		}
	}

	for _, r := range results {
		fc.byHost[r.Host] = append(fc.byHost[r.Host], r.Port)
		if r.HTTP != nil {
			u := r.HTTP.URL
			if u != "" && !fc.seenURL[u] {
				fc.seenURL[u] = true
				fc.webURLs = append(fc.webURLs, u)
			}
		}
	}
	if seedURL != "" && !fc.seenURL[seedURL] {
		fc.seenURL[seedURL] = true
		fc.webURLs = append(fc.webURLs, seedURL)
	}
	for h := range fc.byHost {
		sort.Ints(fc.byHost[h])
	}

	logf := func(format string, args ...any) {
		if !cfg.Silent {
			fmt.Printf("%s "+format+"\n", append([]any{cyan(cfg, "[*]")}, args...)...)
		}
	}

	logf("auto follow-up: nmap=%v nuclei=%v ffuf=%v nxc=%v",
		fc.available["nmap"], fc.available["nuclei"], fc.available["ffuf"], fc.available["nxc"])

	// 1) nmap xác nhận service/cert cho từng host có port mở
	if fc.available["nmap"] {
		hosts := make([]string, 0, len(fc.byHost))
		for h := range fc.byHost {
			hosts = append(hosts, h)
		}
		sort.Slice(hosts, func(i, j int) bool { return ipLess(hosts[i], hosts[j]) })
		for _, h := range hosts {
			ports := fc.byHost[h]
			out := filepath.Join(outdir, "follow_nmap_"+sanitizeLabel(h)+".txt")
			scripts := "ssl-cert,http-title,http-headers,http-methods,banner"
			if containsInt(ports, 445) {
				scripts += ",smb-os-discovery,smb-security-mode,smb2-security-mode,smb-vuln-ms17-010,smb-enum-shares"
			}
			args := []string{
				"-sV", "-Pn", "--version-light", "-T4",
				"--host-timeout", "75s",
				"-p", joinInts(ports),
				"--script", scripts,
				"-oN", out, h,
			}
			logf("nmap %s (%d port) -> %s", h, len(ports), out)
			fc.exec("nmap", args, out, 240*time.Second, false)
			if containsInt(ports, 445) && commandExists("smbclient") {
				sout := filepath.Join(outdir, "follow_smbclient_"+sanitizeLabel(h)+".txt")
				logf("smbclient -L //%s -N -> %s", h, sout)
				fc.execNoFile("smbclient", []string{"-L", "//" + h, "-N", "-m", "SMB3"}, sout, 30*time.Second)
			}
		}
	}

	// 2) nuclei: CVE/exposure cho các URL web tìm được
	if fc.available["nuclei"] && len(fc.webURLs) > 0 {
		for _, u := range fc.webURLs {
			out := filepath.Join(outdir, "follow_nuclei_"+sanitizeLabel(u)+".txt")
			args := []string{
				"-u", u,
				"-tags", cfg.NucleiTags,
				"-severity", "critical,high,medium",
				"-silent", "-nc",
				"-timeout", "8", "-retries", "0",
				"-o", out,
			}
			logf("nuclei %s -> %s", u, out)
			fc.exec("nuclei", args, out, 300*time.Second, true)
		}
	}

	// 3) nxc: chỉ chạy khi host có SMB (445)
	if fc.available["nxc"] {
		for h, ports := range fc.byHost {
			if !containsInt(ports, 445) {
				continue
			}
			out := filepath.Join(outdir, "follow_nxc_smb_"+sanitizeLabel(h)+".txt")
			args := []string{"smb", h, "-u", "", "-p", "", "--shares"}
			logf("nxc smb %s -> %s", h, out)
			fc.execNoFile("nxc", args, out, 90*time.Second)
		}
	}

	// 4) ffuf: content discovery nhẹ cho web URL
	if fc.available["ffuf"] && len(fc.webURLs) > 0 {
		wl := resolveWordlist(cfg, outdir)
		if wl != "" {
			for _, u := range fc.webURLs {
				out := filepath.Join(outdir, "follow_ffuf_"+sanitizeLabel(u)+".json")
				args := []string{
					"-u", strings.TrimRight(u, "/") + "/FUZZ",
					"-w", wl,
					"-k", "-mc", "all", "-fc", "404",
					"-rate", "40", "-t", "20",
					"-noninteractive",
					"-o", out, "-of", "json",
				}
				logf("ffuf %s -> %s", u, out)
				fc.exec("ffuf", args, out, 120*time.Second, true)
			}
		}
	}

	// ghi log follow-up
	if len(fc.files) > 0 {
		var sb strings.Builder
		sb.WriteString("follow-up outputs:\n")
		for _, f := range fc.files {
			sb.WriteString("  " + f + "\n")
		}
		_ = os.WriteFile(filepath.Join(outdir, "followups.txt"), []byte(sb.String()), 0644)
		if !cfg.Silent {
			fmt.Printf("%s follow-up xong: %d file\n", cyan(cfg, "[*]"), len(fc.files))
		}
	}
}

func (fc *followupCtx) exec(name string, args []string, outFile string, timeout time.Duration, quiet bool) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	logPath := filepath.Join(fc.outdir, "follow_cmd.log")
	lf, _ := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if lf != nil {
		defer lf.Close()
		fmt.Fprintf(lf, "$ %s %s\n", name, strings.Join(args, " "))
	}
	if fc.cfg.Silent || quiet {
		cmd.Stdout = lf
		cmd.Stderr = lf
	} else {
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
	}
	err := cmd.Run()
	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			fmt.Fprintf(os.Stderr, "  ! %s timeout sau %s\n", name, timeout)
		} else {
			fmt.Fprintf(os.Stderr, "  ! %s loi: %v\n", name, err)
		}
	}
	if outFile != "" {
		if st, e := os.Stat(outFile); e == nil && st.Size() > 0 {
			fc.files = append(fc.files, fmt.Sprintf("%s (%d bytes)", outFile, st.Size()))
		}
	}
}

func (fc *followupCtx) execNoFile(name string, args []string, outFile string, timeout time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	f, err := os.Create(outFile)
	if err != nil {
		return
	}
	defer f.Close()
	cmd.Stdout = f
	cmd.Stderr = f
	if err := cmd.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "  ! %s loi: %v\n", name, err)
	}
	if st, e := os.Stat(outFile); e == nil && st.Size() > 0 {
		fc.files = append(fc.files, fmt.Sprintf("%s (%d bytes)", outFile, st.Size()))
	}
}

func commandExists(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

func joinInts(xs []int) string {
	parts := make([]string, len(xs))
	for i, x := range xs {
		parts[i] = strconv.Itoa(x)
	}
	return strings.Join(parts, ",")
}

func resolveWordlist(cfg *Config, outdir string) string {
	if cfg.Wordlist != "" {
		if _, err := os.Stat(cfg.Wordlist); err == nil {
			return cfg.Wordlist
		}
	}
	candidates := []string{
		"/usr/share/seclists/Discovery/Web-Content/common.txt",
		"/usr/share/dirb/wordlists/common.txt",
		"/usr/share/wordlists/dirb/common.txt",
		"/usr/share/seclists/Discovery/Web-Content/raft-small-words.txt",
	}
	for _, w := range candidates {
		if _, err := os.Stat(w); err == nil {
			return w
		}
	}
	fallback := filepath.Join(outdir, "wordlist_small.txt")
	content := `admin
login
api
api/v1
cgi-bin
config
console
debug
device
devices
index.html
info
isapi
ISAPI/System/deviceInfo
onvif/device_service
SDK/webLanguage
status
system
user
users
version
web
`
	if err := os.WriteFile(fallback, []byte(content), 0644); err != nil {
		return ""
	}
	return fallback
}

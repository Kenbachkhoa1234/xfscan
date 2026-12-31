package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func colorOn(cfg *Config) bool {
	if cfg.NoColor {
		return false
	}
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	return true
}

func color(cfg *Config, code, s string) string {
	if !colorOn(cfg) {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func cyan(cfg *Config, s string) string   { return color(cfg, "36", s) }
func green(cfg *Config, s string) string  { return color(cfg, "32", s) }
func yellow(cfg *Config, s string) string { return color(cfg, "33", s) }
func red(cfg *Config, s string) string    { return color(cfg, "31", s) }
func dim(cfg *Config, s string) string    { return color(cfg, "90", s) }

func printBanner(cfg *Config) {
	fmt.Printf("%s\n", cyan(cfg, "netprobe "+version+" - recon + poc + brute + auto follow-up"))
	fmt.Printf("%s\n", dim(cfg, "own scanner: port/banner/TLS/HTTP/SNMP -> poc -> brute -> nmap/nuclei/ffuf/nxc"))
}

func formatResult(cfg *Config, r Result) string {
	head := fmt.Sprintf("%s %s:%d", green(cfg, "[+]"), r.Host, r.Port)
	var parts []string
	if r.Service != "" {
		parts = append(parts, r.Service)
	}
	if r.Device != "" {
		parts = append(parts, yellow(cfg, r.Device))
	}
	if r.MAC != "" {
		parts = append(parts, "mac="+r.MAC)
	}
	if r.HTTP != nil {
		s := fmt.Sprintf("http=%d", r.HTTP.Status)
		if r.HTTP.Server != "" {
			s += " server=" + r.HTTP.Server
		}
		if r.HTTP.Title != "" {
			s += " title=" + r.HTTP.Title
		}
		if r.HTTP.Auth != "" {
			s += " auth=" + r.HTTP.Auth
		}
		parts = append(parts, s)
	}
	if r.TLS != nil {
		t := "cert=" + r.TLS.Subject
		if r.TLS.NotAfter != "" {
			t += " (exp " + r.TLS.NotAfter + ")"
		}
		parts = append(parts, t)
	}
	if r.HTTP == nil && r.TLS == nil && r.Banner != "" {
		b := r.Banner
		if len(b) > 100 {
			b = b[:100] + "..."
		}
		parts = append(parts, "banner="+b)
	}
	return head + " " + strings.Join(parts, " | ")
}

func writeResults(cfg *Config, outdir string, results []Result) (string, string, error) {
	ndjsonPath := filepath.Join(outdir, "results.ndjson")
	txtPath := filepath.Join(outdir, "results.txt")

	nf, err := os.Create(ndjsonPath)
	if err != nil {
		return "", "", err
	}
	defer nf.Close()
	tf, err := os.Create(txtPath)
	if err != nil {
		return "", "", err
	}
	defer tf.Close()

	enc := json.NewEncoder(nf)
	for _, r := range results {
		if err := enc.Encode(r); err != nil {
			return ndjsonPath, txtPath, err
		}
		line := formatPlain(r)
		if _, err := fmt.Fprintln(tf, line); err != nil {
			return ndjsonPath, txtPath, err
		}
	}
	return ndjsonPath, txtPath, nil
}

// formatPlain: bản không màu để ghi file.
func formatPlain(r Result) string {
	var parts []string
	if r.Service != "" {
		parts = append(parts, r.Service)
	}
	if r.Device != "" {
		parts = append(parts, r.Device)
	}
	if r.MAC != "" {
		parts = append(parts, "mac="+r.MAC)
	}
	if r.HTTP != nil {
		s := fmt.Sprintf("http=%d", r.HTTP.Status)
		if r.HTTP.Server != "" {
			s += " server=" + r.HTTP.Server
		}
		if r.HTTP.Title != "" {
			s += " title=" + r.HTTP.Title
		}
		if r.HTTP.Auth != "" {
			s += " auth=" + r.HTTP.Auth
		}
		parts = append(parts, s)
	}
	if r.TLS != nil {
		parts = append(parts, "cert="+r.TLS.Subject+" (exp "+r.TLS.NotAfter+")")
	}
	if r.HTTP == nil && r.TLS == nil && r.Banner != "" {
		b := r.Banner
		if len(b) > 100 {
			b = b[:100] + "..."
		}
		parts = append(parts, "banner="+b)
	}
	return fmt.Sprintf("%s:%d %s", r.Host, r.Port, strings.Join(parts, " | "))
}

func writeSummary(cfg *Config, outdir string, results []Result, hostCount, webCount int, hits []BruteHit, pocs []POCHit) {
	var sb strings.Builder
	fmt.Fprintf(&sb, "netprobe %s - %s\n", version, time.Now().Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&sb, "hosts=%d open_ports=%d web=%d poc_hits=%d brute_hits=%d\n\n", hostCount, len(results), webCount, len(pocs), len(hits))
	lastHost := ""
	for _, r := range results {
		if r.Host != lastHost {
			if lastHost != "" {
				sb.WriteString("\n")
			}
			fmt.Fprintf(&sb, "%s\n", r.Host)
			lastHost = r.Host
		}
		fmt.Fprintf(&sb, "  %s\n", formatPlain(r))
	}
	if len(pocs) > 0 {
		sb.WriteString("\npoc hits:\n")
		for _, h := range pocs {
			fmt.Fprintf(&sb, "  [%s] %s %s:%d %s\n", h.Severity, h.Name, h.Host, h.Port, h.Detail)
		}
	}
	if len(hits) > 0 {
		sb.WriteString("\nbrute hits:\n")
		for _, h := range hits {
			fmt.Fprintf(&sb, "  %s %s:%d user=%q pass=%q %s\n", h.Service, h.Host, h.Port, h.Username, h.Password, h.Detail)
		}
	}
	_ = os.WriteFile(filepath.Join(outdir, "summary.txt"), []byte(sb.String()), 0644)
}

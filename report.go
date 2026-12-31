package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func mdCell(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) > 200 {
		s = s[:200] + "..."
	}
	return s
}

// writeReport: xuat report.md (markdown) de doc/share nhanh.
func writeReport(cfg *Config, outdir string, results []Result, hostCount, webCount int, hits []BruteHit, pocs []POCHit) {
	if outdir == "" {
		return
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "# netprobe %s report\n\n", version)
	fmt.Fprintf(&sb, "- Time: %s\n- Targets: %d hosts, %d open ports, %d web\n- POC hits: %d\n- Brute hits: %d\n\n",
		time.Now().Format("2006-01-02 15:04:05"), hostCount, len(results), webCount, len(pocs), len(hits))

	if len(pocs) > 0 {
		sb.WriteString("## POC hits\n\n| Severity | Check | Target | Detail |\n|---|---|---|---|\n")
		for _, h := range pocs {
			fmt.Fprintf(&sb, "| %s | %s | %s:%d | %s |\n", h.Severity, mdCell(h.Name), h.Host, h.Port, mdCell(h.Detail))
		}
		sb.WriteString("\n")
	}
	if len(hits) > 0 {
		sb.WriteString("## Brute hits\n\n| Service | Target | Username | Password | Detail |\n|---|---|---|---|---|\n")
		for _, h := range hits {
			fmt.Fprintf(&sb, "| %s | %s:%d | %s | %s | %s |\n", h.Service, h.Host, h.Port, mdCell(h.Username), mdCell(h.Password), mdCell(h.Detail))
		}
		sb.WriteString("\n")
	}

	sb.WriteString("## Services\n\n")
	lastHost := ""
	for _, r := range results {
		if r.Host != lastHost {
			if lastHost != "" {
				sb.WriteString("\n")
			}
			fmt.Fprintf(&sb, "### %s\n\n| Port | Service | Device | MAC | HTTP | Banner |\n|---|---|---|---|---|---|\n", r.Host)
			lastHost = r.Host
		}
		httpInfo := ""
		if r.HTTP != nil {
			httpInfo = fmt.Sprintf("%d", r.HTTP.Status)
			if r.HTTP.Title != "" {
				httpInfo += " " + r.HTTP.Title
			}
			if r.HTTP.Auth != "" {
				httpInfo += " auth=" + r.HTTP.Auth
			}
		}
		banner := r.Banner
		if banner == "" && r.TLS != nil {
			banner = "cert: " + r.TLS.Subject
		}
		fmt.Fprintf(&sb, "| %d | %s | %s | %s | %s | %s |\n", r.Port, mdCell(r.Service), mdCell(r.Device), mdCell(r.MAC), mdCell(httpInfo), mdCell(banner))
	}
	_ = os.WriteFile(filepath.Join(outdir, "report.md"), []byte(sb.String()), 0644)
}

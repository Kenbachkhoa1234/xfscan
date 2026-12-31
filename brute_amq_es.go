package main

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// ---------------- HTTP helpers cho service web API ----------------

func simpleHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			DisableKeepAlives: true,
			DialContext:       (&net.Dialer{Timeout: timeout}).DialContext,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func httpGetBasic(client *http.Client, u, user, pass string, limit int64) (int, http.Header, []byte, error) {
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return 0, nil, nil, err
	}
	if user != "" || pass != "" {
		req.SetBasicAuth(user, pass)
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; netprobe/"+version+")")
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, limit))
	return resp.StatusCode, resp.Header, body, nil
}

func serviceHTTPURL(host string, port int, httpsPorts map[int]bool, path string) string {
	scheme := "http"
	if httpsPorts[port] || port == 443 || port == 8443 {
		scheme = "https"
	}
	return fmt.Sprintf("%s://%s%s", scheme, net.JoinHostPort(host, fmt.Sprintf("%d", port)), path)
}

func httpErrStatus(status int, svc string, err error) (attemptStatus, string) {
	if err == nil {
		return attemptFail, fmt.Sprintf("%s: http %d", svc, status)
	}
	es := strings.ToLower(err.Error())
	if strings.Contains(es, "timeout") {
		return attemptNetErr, svc + ": timeout"
	}
	return attemptNetErr, svc + ": " + err.Error()
}

// ---------------- ActiveMQ web console (8161) HTTP Basic ----------------

func activemqURL(host string, port int) string {
	scheme := "http"
	if port == 8443 || port == 443 {
		scheme = "https"
	}
	return fmt.Sprintf("%s://%s:%d/admin/", scheme, host, port)
}

func activemqNoAuth(host string, port int, timeout time.Duration) (bool, string, error) {
	client := simpleHTTPClient(timeout)
	defer client.CloseIdleConnections()
	st, _, body, err := httpGetBasic(client, activemqURL(host, port), "", "", 128*1024)
	if err != nil {
		return false, "", err
	}
	if st == 200 && strings.Contains(strings.ToLower(string(body)), "activemq") {
		return true, "activemq web console khong can auth", nil
	}
	if st == 401 || st == 403 {
		return false, "activemq yeu cau auth", nil
	}
	return false, fmt.Sprintf("activemq: http %d", st), nil
}

func activemqAttempt(host string, port int, user, pass string, timeout time.Duration) (attemptStatus, string) {
	client := simpleHTTPClient(timeout)
	defer client.CloseIdleConnections()
	st, hdr, body, err := httpGetBasic(client, activemqURL(host, port), user, pass, 128*1024)
	if err != nil {
		return httpErrStatus(0, "activemq", err)
	}
	switch st {
	case 200:
		if strings.Contains(strings.ToLower(string(body)), "activemq") {
			return attemptSuccess, "activemq web console ok"
		}
		return attemptFail, "activemq: http 200 nhung khong phai console"
	case 301, 302, 303, 307, 308:
		loc := strings.ToLower(hdr.Get("Location"))
		if loc == "" || strings.Contains(loc, "admin") || strings.Contains(loc, "login") || strings.Contains(loc, "index") {
			return attemptSuccess, fmt.Sprintf("activemq web console ok (http %d)", st)
		}
		return attemptFail, "activemq: redirect la"
	case 401, 403, 407:
		return attemptFail, ""
	}
	return attemptFail, fmt.Sprintf("activemq: http %d", st)
}

// ---------------- Elasticsearch (9200) HTTP Basic ----------------

func elasticsearchVersion(client *http.Client, host string, port int, user, pass string) (string, int, error) {
	u := fmt.Sprintf("http://%s:%d/", host, port)
	st, _, body, err := httpGetBasic(client, u, user, pass, 256*1024)
	// ES 8+ co the bat HTTPS tren 9200: thu lai bang https neu http bi ngat/bao plain HTTP.
	if err != nil && !strings.Contains(strings.ToLower(err.Error()), "timeout") {
		u = fmt.Sprintf("https://%s:%d/", host, port)
		st, _, body, err = httpGetBasic(client, u, user, pass, 256*1024)
	} else if err == nil && st == 400 && strings.Contains(strings.ToLower(string(body)), "plain http") {
		u = fmt.Sprintf("https://%s:%d/", host, port)
		st, _, body, err = httpGetBasic(client, u, user, pass, 256*1024)
	}
	if err != nil {
		return "", 0, err
	}
	if st != 200 {
		return "", st, nil
	}
	var d struct {
		ClusterName string `json:"cluster_name"`
		Version     struct {
			Number string `json:"number"`
		} `json:"version"`
	}
	if json.Unmarshal(body, &d) != nil || d.Version.Number == "" {
		return "", st, nil
	}
	detail := d.Version.Number
	if d.ClusterName != "" {
		detail += " cluster=" + d.ClusterName
	}
	return detail, st, nil
}

func elasticsearchNoAuth(host string, port int, timeout time.Duration) (bool, string, error) {
	client := simpleHTTPClient(timeout)
	defer client.CloseIdleConnections()
	ver, st, err := elasticsearchVersion(client, host, port, "", "")
	if err != nil {
		return false, "", err
	}
	if ver != "" {
		return true, "elasticsearch " + ver + " khong can auth", nil
	}
	if st == 401 || st == 403 {
		return false, "elasticsearch yeu cau auth", nil
	}
	return false, fmt.Sprintf("elasticsearch: http %d", st), nil
}

func elasticsearchAttempt(host string, port int, user, pass string, timeout time.Duration) (attemptStatus, string) {
	client := simpleHTTPClient(timeout)
	defer client.CloseIdleConnections()
	ver, st, err := elasticsearchVersion(client, host, port, user, pass)
	if err != nil {
		return httpErrStatus(0, "elasticsearch", err)
	}
	if ver != "" {
		return attemptSuccess, "elasticsearch " + ver + " auth ok"
	}
	if st == 401 || st == 403 || st == 200 {
		return attemptFail, ""
	}
	return attemptFail, fmt.Sprintf("elasticsearch: http %d", st)
}

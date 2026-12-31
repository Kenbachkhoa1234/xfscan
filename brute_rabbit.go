package main

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// ---------------- RabbitMQ management API (HTTP basic) ----------------

func rabbitAPIURL(host string, port int, path string) string {
	scheme := "http"
	if port == 15671 || port == 443 || port == 8443 {
		scheme = "https"
	}
	return fmt.Sprintf("%s://%s%s", scheme, net.JoinHostPort(host, strconv.Itoa(port)), path)
}

func rabbitHTTPClient(timeout time.Duration) *http.Client {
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

func rabbitOverview(client *http.Client, u, user, pass string) (int, []byte, error) {
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return 0, nil, err
	}
	if user != "" || pass != "" {
		req.SetBasicAuth(user, pass)
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; netprobe/"+version+")")
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
	return resp.StatusCode, body, nil
}

func rabbitAttempt(host string, port int, user, pass string, timeout time.Duration) (attemptStatus, string) {
	client := rabbitHTTPClient(timeout)
	defer client.CloseIdleConnections()
	u := rabbitAPIURL(host, port, "/api/overview")
	st, body, err := rabbitOverview(client, u, user, pass)
	if err != nil {
		es := strings.ToLower(err.Error())
		if strings.Contains(es, "timeout") {
			return attemptNetErr, "rabbitmq: timeout"
		}
		return attemptNetErr, "rabbitmq: " + err.Error()
	}
	if st == 200 && strings.Contains(string(body), "rabbitmq_version") {
		return attemptSuccess, "rabbitmq mgmt ok"
	}
	if st == 401 || st == 403 {
		return attemptFail, ""
	}
	return attemptFail, fmt.Sprintf("rabbitmq: http %d", st)
}

func rabbitNoAuth(host string, port int, timeout time.Duration) (bool, string, error) {
	client := rabbitHTTPClient(timeout)
	defer client.CloseIdleConnections()
	u := rabbitAPIURL(host, port, "/api/overview")
	st, body, err := rabbitOverview(client, u, "", "")
	if err != nil {
		return false, "", err
	}
	if st == 200 && strings.Contains(string(body), "rabbitmq_version") {
		return true, "rabbitmq mgmt khong can auth", nil
	}
	return false, fmt.Sprintf("rabbitmq: http %d", st), nil
}

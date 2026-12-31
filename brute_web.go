package main

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// webAttemptURL thu HTTP Basic auth tren URL da biet (thuong la trang tra 401).
func webAttemptURL(baseURL, user, pass string, timeout time.Duration) (attemptStatus, string) {
	if _, err := url.Parse(baseURL); err != nil {
		return attemptFail, ""
	}
	tr := &http.Transport{
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		DialContext:       (&net.Dialer{Timeout: timeout}).DialContext,
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequest(http.MethodGet, baseURL, nil)
	if err != nil {
		return attemptFail, ""
	}
	req.SetBasicAuth(user, pass)
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; netprobe/"+version+")")
	resp, err := client.Do(req)
	if err != nil {
		es := strings.ToLower(err.Error())
		if strings.Contains(es, "timeout") || strings.Contains(es, "eof") ||
			strings.Contains(es, "reset") || strings.Contains(es, "refused") ||
			strings.Contains(es, "no such host") {
			return attemptNetErr, err.Error()
		}
		return attemptNetErr, err.Error()
	}
	defer resp.Body.Close()
	_, _ = io.CopyN(io.Discard, resp.Body, 4096)
	switch resp.StatusCode {
	case http.StatusUnauthorized, http.StatusProxyAuthRequired, http.StatusForbidden:
		return attemptFail, ""
	}
	return attemptSuccess, fmt.Sprintf("http basic ok (%d)", resp.StatusCode)
}

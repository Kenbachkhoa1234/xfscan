package main

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

func tlsUpgrade(conn net.Conn, host string, timeout time.Duration) (net.Conn, error) {
	tc := tls.Client(conn, &tls.Config{InsecureSkipVerify: true, ServerName: host})
	if err := tc.Handshake(); err != nil {
		return nil, err
	}
	return tc, nil
}

func smtpReadReply(r *bufio.Reader) (int, string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return 0, "", err
	}
	line = strings.TrimRight(line, "\r\n")
	if len(line) < 3 {
		return 0, line, fmt.Errorf("short smtp reply")
	}
	code, err := strconv.Atoi(line[:3])
	if err != nil {
		return 0, line, fmt.Errorf("bad smtp code")
	}
	text := line
	for len(line) > 3 && line[3] == '-' {
		l2, err := r.ReadString('\n')
		if err != nil {
			return code, text, err
		}
		l2 = strings.TrimRight(l2, "\r\n")
		text += "\n" + l2
		line = l2
	}
	return code, text, nil
}

func smtpAttempt(host string, port int, user, pass string, timeout time.Duration) (attemptStatus, string) {
	conn, err := dialTimeout(host, port, timeout)
	if err != nil {
		return attemptNetErr, err.Error()
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout + 8*time.Second))

	if port == 465 {
		tc, err := tlsUpgrade(conn, host, timeout)
		if err != nil {
			return attemptNetErr, "tls: " + err.Error()
		}
		conn = tc
	}
	r := bufio.NewReader(conn)
	code, _, err := smtpReadReply(r)
	if err != nil {
		return attemptNetErr, err.Error()
	}
	if code != 220 {
		return attemptFail, ""
	}
	if _, err := fmt.Fprintf(conn, "EHLO netprobe.local\r\n"); err != nil {
		return attemptNetErr, err.Error()
	}
	code, ehlo, err := smtpReadReply(r)
	if err != nil {
		return attemptNetErr, err.Error()
	}
	if code != 250 {
		return attemptFail, ""
	}
	if (port == 587 || port == 25) && strings.Contains(strings.ToUpper(ehlo), "STARTTLS") {
		if _, err := fmt.Fprintf(conn, "STARTTLS\r\n"); err == nil {
			if c, _, e := smtpReadReply(r); e == nil && c == 220 {
				if tc, e := tlsUpgrade(conn, host, timeout); e == nil {
					conn = tc
					r = bufio.NewReader(conn)
					_, _ = fmt.Fprintf(conn, "EHLO netprobe.local\r\n")
					_, _, _ = smtpReadReply(r)
				}
			}
		}
	}

	token := base64.StdEncoding.EncodeToString([]byte("\x00" + user + "\x00" + pass))
	if _, err := fmt.Fprintf(conn, "AUTH PLAIN %s\r\n", token); err != nil {
		return attemptNetErr, err.Error()
	}
	code, _, err = smtpReadReply(r)
	if err != nil {
		return attemptNetErr, err.Error()
	}
	if code == 235 {
		return attemptSuccess, "smtp AUTH PLAIN ok"
	}
	if code == 535 || code == 534 || code == 530 || code == 454 {
		return attemptFail, ""
	}
	// fallback AUTH LOGIN
	if _, err := fmt.Fprintf(conn, "AUTH LOGIN\r\n"); err != nil {
		return attemptNetErr, err.Error()
	}
	code, _, err = smtpReadReply(r)
	if err != nil {
		return attemptNetErr, err.Error()
	}
	if code != 334 {
		return attemptFail, ""
	}
	if _, err := fmt.Fprintf(conn, "%s\r\n", base64.StdEncoding.EncodeToString([]byte(user))); err != nil {
		return attemptNetErr, err.Error()
	}
	code, _, err = smtpReadReply(r)
	if err != nil || code != 334 {
		return attemptFail, ""
	}
	if _, err := fmt.Fprintf(conn, "%s\r\n", base64.StdEncoding.EncodeToString([]byte(pass))); err != nil {
		return attemptNetErr, err.Error()
	}
	code, _, err = smtpReadReply(r)
	if err != nil {
		return attemptNetErr, err.Error()
	}
	if code == 235 {
		return attemptSuccess, "smtp AUTH LOGIN ok"
	}
	return attemptFail, ""
}

func pop3Attempt(host string, port int, user, pass string, timeout time.Duration) (attemptStatus, string) {
	conn, err := dialTimeout(host, port, timeout)
	if err != nil {
		return attemptNetErr, err.Error()
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout + 4*time.Second))
	if port == 995 {
		tc, err := tlsUpgrade(conn, host, timeout)
		if err != nil {
			return attemptNetErr, "tls: " + err.Error()
		}
		conn = tc
	}
	r := bufio.NewReader(conn)
	line, err := r.ReadString('\n')
	if err != nil {
		return attemptNetErr, err.Error()
	}
	if !strings.HasPrefix(line, "+OK") {
		return attemptFail, ""
	}
	if _, err := fmt.Fprintf(conn, "USER %s\r\n", user); err != nil {
		return attemptNetErr, err.Error()
	}
	line, err = r.ReadString('\n')
	if err != nil {
		return attemptNetErr, err.Error()
	}
	if !strings.HasPrefix(line, "+OK") {
		return attemptFail, ""
	}
	if _, err := fmt.Fprintf(conn, "PASS %s\r\n", pass); err != nil {
		return attemptNetErr, err.Error()
	}
	line, err = r.ReadString('\n')
	if err != nil {
		return attemptNetErr, err.Error()
	}
	if strings.HasPrefix(line, "+OK") {
		return attemptSuccess, "pop3 PASS ok"
	}
	return attemptFail, ""
}

func imapQuote(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return `"` + s + `"`
}

func imapAttempt(host string, port int, user, pass string, timeout time.Duration) (attemptStatus, string) {
	conn, err := dialTimeout(host, port, timeout)
	if err != nil {
		return attemptNetErr, err.Error()
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout + 4*time.Second))
	if port == 993 {
		tc, err := tlsUpgrade(conn, host, timeout)
		if err != nil {
			return attemptNetErr, "tls: " + err.Error()
		}
		conn = tc
	}
	r := bufio.NewReader(conn)
	line, err := r.ReadString('\n')
	if err != nil {
		return attemptNetErr, err.Error()
	}
	if !strings.HasPrefix(strings.ToUpper(line), "* OK") && !strings.HasPrefix(strings.ToUpper(line), "* PREAUTH") {
		return attemptFail, ""
	}
	if _, err := fmt.Fprintf(conn, "a1 LOGIN %s %s\r\n", imapQuote(user), imapQuote(pass)); err != nil {
		return attemptNetErr, err.Error()
	}
	for i := 0; i < 20; i++ {
		line, err := r.ReadString('\n')
		if err != nil {
			return attemptNetErr, err.Error()
		}
		up := strings.ToUpper(strings.TrimSpace(line))
		if strings.HasPrefix(up, "A1 ") {
			if strings.HasPrefix(up, "A1 OK") {
				return attemptSuccess, "imap LOGIN ok"
			}
			return attemptFail, ""
		}
	}
	return attemptFail, ""
}

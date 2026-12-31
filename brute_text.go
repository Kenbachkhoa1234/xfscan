package main

import (
	"bufio"
	"crypto/des"
	"encoding/binary"
	"fmt"
	"io"
	"math/bits"
	"net"
	"strconv"
	"strings"
	"time"
)

func dialTimeout(host string, port int, timeout time.Duration) (net.Conn, error) {
	return net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), timeout)
}

// ---------------- Redis ----------------

func redisCommand(conn net.Conn, r *bufio.Reader, args ...string) (string, error) {
	var sb strings.Builder
	fmt.Fprintf(&sb, "*%d\r\n", len(args))
	for _, a := range args {
		fmt.Fprintf(&sb, "$%d\r\n%s\r\n", len(a), a)
	}
	if _, err := conn.Write([]byte(sb.String())); err != nil {
		return "", err
	}
	line, err := r.ReadString('\n')
	if err != nil {
		return "", err
	}
	line = strings.TrimRight(line, "\r\n")
	if strings.HasPrefix(line, "$") {
		n, _ := strconv.Atoi(strings.TrimSpace(line[1:]))
		if n >= 0 {
			buf := make([]byte, n+2)
			if _, err := io.ReadFull(r, buf); err != nil {
				return line, nil
			}
			return "$" + strings.TrimRight(string(buf), "\r\n"), nil
		}
	}
	return line, nil
}

func redisNoAuth(host string, port int, timeout time.Duration) (bool, string, error) {
	conn, err := dialTimeout(host, port, timeout)
	if err != nil {
		return false, "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout + time.Second))
	r := bufio.NewReader(conn)
	reply, err := redisCommand(conn, r, "PING")
	if err != nil {
		return false, "", err
	}
	if strings.HasPrefix(reply, "+PONG") {
		return true, "redis khong dat mat khau", nil
	}
	return false, reply, nil
}

func redisAttempt(host string, port int, user, pass string, timeout time.Duration) (attemptStatus, string) {
	conn, err := dialTimeout(host, port, timeout)
	if err != nil {
		return attemptNetErr, err.Error()
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout + time.Second))
	r := bufio.NewReader(conn)
	var args []string
	if user != "" && !strings.EqualFold(user, "default") {
		args = []string{"AUTH", user, pass}
	} else {
		args = []string{"AUTH", pass}
	}
	reply, err := redisCommand(conn, r, args...)
	if err != nil {
		return attemptNetErr, err.Error()
	}
	if strings.HasPrefix(reply, "+OK") {
		return attemptSuccess, "AUTH ok"
	}
	// legacy fallback: AUTH user pass not supported (Redis < 6) -> thu AUTH pass
	if len(args) == 3 && strings.Contains(strings.ToLower(reply), "wrong number") {
		reply, err = redisCommand(conn, r, "AUTH", pass)
		if err != nil {
			return attemptNetErr, err.Error()
		}
		if strings.HasPrefix(reply, "+OK") {
			return attemptSuccess, "AUTH ok"
		}
	}
	return attemptFail, ""
}

// ---------------- FTP ----------------

func ftpReadReply(r *bufio.Reader) (int, string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return 0, "", err
	}
	line = strings.TrimRight(line, "\r\n")
	if len(line) < 3 {
		return 0, line, fmt.Errorf("short ftp reply")
	}
	code, err := strconv.Atoi(line[:3])
	if err != nil {
		return 0, line, fmt.Errorf("bad ftp code")
	}
	text := line
	if len(line) > 3 && line[3] == '-' {
		prefix := line[:3]
		for {
			l2, err := r.ReadString('\n')
			if err != nil {
				return code, text, err
			}
			l2 = strings.TrimRight(l2, "\r\n")
			text += "\n" + l2
			if strings.HasPrefix(l2, prefix) && (len(l2) == 3 || l2[3] == ' ') {
				break
			}
		}
	}
	return code, text, nil
}

func ftpAttempt(host string, port int, user, pass string, timeout time.Duration) (attemptStatus, string) {
	conn, err := dialTimeout(host, port, timeout)
	if err != nil {
		return attemptNetErr, err.Error()
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout + 2*time.Second))
	r := bufio.NewReader(conn)
	code, _, err := ftpReadReply(r)
	if err != nil {
		return attemptNetErr, err.Error()
	}
	if code != 220 {
		return attemptFail, ""
	}
	if _, err := fmt.Fprintf(conn, "USER %s\r\n", user); err != nil {
		return attemptNetErr, err.Error()
	}
	code, _, err = ftpReadReply(r)
	if err != nil {
		return attemptNetErr, err.Error()
	}
	if code == 230 {
		return attemptSuccess, "USER khong can password"
	}
	if code == 332 {
		return attemptFail, ""
	}
	if code != 331 {
		return attemptFail, ""
	}
	if _, err := fmt.Fprintf(conn, "PASS %s\r\n", pass); err != nil {
		return attemptNetErr, err.Error()
	}
	code, _, err = ftpReadReply(r)
	if err != nil {
		return attemptNetErr, err.Error()
	}
	if code == 230 {
		return attemptSuccess, "PASS ok"
	}
	return attemptFail, ""
}

// ---------------- Telnet ----------------

func telnetRead(r *bufio.Reader, conn net.Conn, dur time.Duration) string {
	deadline := time.Now().Add(dur)
	var out []byte
	for {
		_ = conn.SetReadDeadline(deadline)
		b, err := r.ReadByte()
		if err != nil {
			break
		}
		if b == 255 { // IAC
			b2, err := r.ReadByte()
			if err != nil {
				break
			}
			switch b2 {
			case 251, 252, 253, 254: // WILL WONT DO DONT
				b3, err := r.ReadByte()
				if err == nil {
					switch b2 {
					case 251: // WILL -> DONT
						_, _ = conn.Write([]byte{255, 254, b3})
					case 253: // DO -> WONT
						_, _ = conn.Write([]byte{255, 252, b3})
					}
				}
			case 250: // SB ... IAC SE
				for {
					x, err := r.ReadByte()
					if err != nil {
						break
					}
					if x == 255 {
						y, err := r.ReadByte()
						if err != nil {
							break
						}
						if y == 240 {
							break
						}
					}
				}
			}
			continue
		}
		if b == '\r' || b == 0 || b == '\b' || b == 7 {
			continue
		}
		if b >= 32 || b == '\n' || b == '\t' {
			out = append(out, b)
		}
		if len(out) >= 4096 || time.Now().After(deadline) {
			break
		}
	}
	return string(out)
}

func telnetLooksLikeFail(s string) bool {
	l := strings.ToLower(s)
	for _, m := range []string{
		"login incorrect", "incorrect", "invalid password", "authentication failed",
		"login failed", "permission denied", "access denied", "bad password",
		"wrong password", "try again",
	} {
		if strings.Contains(l, m) {
			return true
		}
	}
	return false
}

func telnetLooksLikeShell(s string) bool {
	t := strings.TrimSpace(s)
	if strings.Contains(t, "uid=") || strings.Contains(t, "gid=") {
		return true
	}
	lines := strings.Split(t, "\n")
	if len(lines) == 0 {
		return false
	}
	last := strings.TrimSpace(lines[len(lines)-1])
	if len(last) == 0 || len(last) > 80 {
		return false
	}
	if strings.HasSuffix(last, "#") || strings.HasSuffix(last, "$") || strings.HasSuffix(last, ">") || strings.HasSuffix(last, "~]") {
		return true
	}
	l := strings.ToLower(t)
	return strings.Contains(l, "last login") || strings.Contains(l, "busybox") || strings.Contains(l, "welcome")
}

func telnetAttempt(host string, port int, user, pass string, timeout time.Duration) (attemptStatus, string) {
	conn, err := dialTimeout(host, port, timeout)
	if err != nil {
		return attemptNetErr, err.Error()
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout + 8*time.Second))
	r := bufio.NewReader(conn)

	initial := telnetRead(r, conn, 800*time.Millisecond)
	low := strings.ToLower(initial)
	if !strings.Contains(low, "login") && !strings.Contains(low, "username") && !strings.Contains(low, "password") {
		_, _ = conn.Write([]byte("\r\n"))
		initial += telnetRead(r, conn, 600*time.Millisecond)
		low = strings.ToLower(initial)
	}

	if strings.Contains(low, "password") && !strings.Contains(low, "login") && !strings.Contains(low, "username") {
		_, _ = fmt.Fprintf(conn, "%s\r\n", pass)
	} else {
		if _, err := fmt.Fprintf(conn, "%s\r\n", user); err != nil {
			return attemptNetErr, err.Error()
		}
		afterUser := telnetRead(r, conn, 1200*time.Millisecond)
		lowUser := strings.ToLower(afterUser)
		if telnetLooksLikeShell(afterUser) && !telnetLooksLikeFail(lowUser) && !strings.Contains(lowUser, "password") {
			return attemptSuccess, "login khong can password"
		}
		if strings.Contains(lowUser, "password") {
			_, _ = fmt.Fprintf(conn, "%s\r\n", pass)
		} else if strings.Contains(lowUser, "login") || strings.Contains(lowUser, "username") {
			return attemptFail, ""
		} else {
			return attemptFail, ""
		}
	}

	out := telnetRead(r, conn, 1500*time.Millisecond)
	if telnetLooksLikeFail(out) {
		return attemptFail, ""
	}
	if telnetLooksLikeShell(out) {
		return attemptSuccess, "prompt detected"
	}
	_, _ = conn.Write([]byte("id\r\n"))
	out2 := telnetRead(r, conn, 1200*time.Millisecond)
	if telnetLooksLikeFail(out2) {
		return attemptFail, ""
	}
	if strings.Contains(strings.ToLower(out2), "uid=") || telnetLooksLikeShell(out2) {
		return attemptSuccess, "prompt detected"
	}
	return attemptFail, ""
}

// ---------------- VNC ----------------

func vncReadBanner(conn net.Conn, timeout time.Duration) (int, error) {
	_ = conn.SetReadDeadline(time.Now().Add(timeout + time.Second))
	buf := make([]byte, 12)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return 0, err
	}
	s := string(buf)
	if !strings.HasPrefix(s, "RFB ") {
		return 0, fmt.Errorf("not vnc")
	}
	var major, minor int
	if _, err := fmt.Sscanf(s, "RFB %3d.%3d\n", &major, &minor); err != nil {
		return 0, err
	}
	if major != 3 {
		return 0, fmt.Errorf("unsupported rfb %d.%d", major, minor)
	}
	reply := "RFB 003.008\n"
	if minor >= 8 && minor < 100 {
		reply = "RFB 003.008\n"
	} else if minor >= 7 {
		reply = "RFB 003.007\n"
	} else if minor == 3 {
		reply = "RFB 003.003\n"
	} else {
		reply = "RFB 003.008\n"
	}
	if _, err := conn.Write([]byte(reply)); err != nil {
		return 0, err
	}
	return minor, nil
}

// vncSecurity tra ve secType: 1 = None, 2 = VNC Auth (kem challenge), 0 = khong ho tro.
func vncSecurity(conn net.Conn, minor int, timeout time.Duration) (byte, []byte, error) {
	_ = conn.SetReadDeadline(time.Now().Add(timeout + 2*time.Second))
	if minor >= 7 && minor < 100 || minor >= 800 {
		var n [1]byte
		if _, err := io.ReadFull(conn, n[:]); err != nil {
			return 0, nil, err
		}
		count := int(n[0])
		if count == 0 {
			var l [4]byte
			_, _ = io.ReadFull(conn, l[:])
			rl := binary.BigEndian.Uint32(l[:])
			if rl > 0 && rl < 4096 {
				reason := make([]byte, rl)
				_, _ = io.ReadFull(conn, reason)
				return 0, nil, fmt.Errorf("vnc refused: %s", strings.TrimSpace(string(reason)))
			}
			return 0, nil, fmt.Errorf("vnc refused")
		}
		types := make([]byte, count)
		if _, err := io.ReadFull(conn, types); err != nil {
			return 0, nil, err
		}
		hasNone, hasVnc := false, false
		for _, t := range types {
			if t == 1 {
				hasNone = true
			}
			if t == 2 {
				hasVnc = true
			}
		}
		if hasNone {
			return 1, nil, nil
		}
		if !hasVnc {
			return 0, nil, fmt.Errorf("vnc: khong ho tro %v", types)
		}
		if _, err := conn.Write([]byte{2}); err != nil {
			return 0, nil, err
		}
		ch := make([]byte, 16)
		if _, err := io.ReadFull(conn, ch); err != nil {
			return 0, nil, err
		}
		return 2, ch, nil
	}
	// RFB 3.3
	var st [4]byte
	if _, err := io.ReadFull(conn, st[:]); err != nil {
		return 0, nil, err
	}
	sec := binary.BigEndian.Uint32(st[:])
	switch sec {
	case 1:
		return 1, nil, nil
	case 2:
		ch := make([]byte, 16)
		if _, err := io.ReadFull(conn, ch); err != nil {
			return 0, nil, err
		}
		return 2, ch, nil
	default:
		return 0, nil, fmt.Errorf("vnc security type %d", sec)
	}
}

func vncNoAuth(host string, port int, timeout time.Duration) (bool, string, error) {
	conn, err := dialTimeout(host, port, timeout)
	if err != nil {
		return false, "", err
	}
	defer conn.Close()
	minor, err := vncReadBanner(conn, timeout)
	if err != nil {
		return false, "", err
	}
	sec, _, err := vncSecurity(conn, minor, timeout)
	if err != nil {
		return false, "", err
	}
	if sec == 1 {
		return true, "vnc khong dat mat khau", nil
	}
	return false, "", nil
}

func vncAttempt(host string, port int, pass string, timeout time.Duration) (attemptStatus, string) {
	conn, err := dialTimeout(host, port, timeout)
	if err != nil {
		return attemptNetErr, err.Error()
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout + 3*time.Second))
	minor, err := vncReadBanner(conn, timeout)
	if err != nil {
		return attemptNetErr, err.Error()
	}
	sec, challenge, err := vncSecurity(conn, minor, timeout)
	if err != nil {
		return attemptFail, err.Error()
	}
	if sec == 1 {
		return attemptSuccess, "vnc khong dat mat khau"
	}
	if sec != 2 || len(challenge) != 16 {
		return attemptFail, ""
	}
	key := make([]byte, 8)
	copy(key, []byte(pass))
	for i := range key {
		key[i] = bits.Reverse8(key[i])
	}
	block, err := des.NewCipher(key)
	if err != nil {
		return attemptFail, err.Error()
	}
	resp := make([]byte, 16)
	block.Encrypt(resp[0:8], challenge[0:8])
	block.Encrypt(resp[8:16], challenge[8:16])
	if _, err := conn.Write(resp); err != nil {
		return attemptNetErr, err.Error()
	}
	var res [4]byte
	if _, err := io.ReadFull(conn, res[:]); err != nil {
		return attemptNetErr, err.Error()
	}
	if binary.BigEndian.Uint32(res[:]) == 0 {
		return attemptSuccess, "vnc password ok"
	}
	return attemptFail, ""
}

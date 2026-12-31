package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

// ---------------- MySQL ----------------

func mysqlReadPacket(conn net.Conn) (byte, []byte, error) {
	var h [4]byte
	if _, err := io.ReadFull(conn, h[:]); err != nil {
		return 0, nil, err
	}
	l := int(h[0]) | int(h[1])<<8 | int(h[2])<<16
	seq := h[3]
	if l < 0 || l > 1<<24 {
		return 0, nil, fmt.Errorf("mysql packet qua lon")
	}
	buf := make([]byte, l)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return 0, nil, err
	}
	return seq, buf, nil
}

func mysqlWritePacket(conn net.Conn, seq byte, payload []byte) error {
	h := []byte{byte(len(payload)), byte(len(payload) >> 8), byte(len(payload) >> 16), seq}
	if _, err := conn.Write(append(h, payload...)); err != nil {
		return err
	}
	return nil
}

func mysqlBaseCaps() uint32 {
	return 0x00000001 | 0x00000004 | 0x00000200 | 0x00002000 | 0x00008000 | 0x00080000
}

func mysqlParseGreeting(p []byte) (seed []byte, plugin string, caps uint32, ok bool) {
	if len(p) < 10 {
		return nil, "", 0, false
	}
	idx := 1
	end := bytes.IndexByte(p[idx:], 0)
	if end < 0 {
		return nil, "", 0, false
	}
	idx += end + 1
	if idx+4+8+1+2 > len(p) {
		return nil, "", 0, false
	}
	idx += 4
	seed1 := append([]byte{}, p[idx:idx+8]...)
	idx += 8
	idx++ // filler
	capLow := uint32(binary.LittleEndian.Uint16(p[idx:]))
	idx += 2
	if idx >= len(p) {
		return seed1, "mysql_native_password", capLow, true
	}
	idx++ // charset
	idx += 2
	if idx+2 > len(p) {
		return seed1, "mysql_native_password", capLow, true
	}
	capHigh := uint32(binary.LittleEndian.Uint16(p[idx:]))
	idx += 2
	caps = capLow | capHigh<<16
	authLen := 0
	if idx < len(p) {
		authLen = int(p[idx])
		idx++
	}
	idx += 10
	part2len := 13
	if authLen > 8 {
		part2len = authLen - 8
		if part2len < 13 {
			part2len = 13
		}
	}
	var seed2 []byte
	if idx+part2len <= len(p) {
		seed2 = p[idx : idx+part2len]
		idx += part2len
	} else if idx < len(p) {
		seed2 = p[idx:]
		idx = len(p)
	}
	seed2 = bytes.TrimRight(seed2, "\x00")
	seed = append(seed1, seed2...)
	if idx < len(p) {
		rest := p[idx:]
		if nul := bytes.IndexByte(rest, 0); nul >= 0 {
			plugin = string(rest[:nul])
		} else {
			plugin = string(rest)
		}
	}
	if plugin == "" {
		plugin = "mysql_native_password"
	}
	return seed, plugin, caps, true
}

func mysqlAuthResponse(plugin, pass string, seed []byte, useTLS bool) []byte {
	switch plugin {
	case "mysql_native_password":
		if pass == "" {
			return nil
		}
		h1 := sha1.Sum([]byte(pass))
		h2 := sha1.Sum(h1[:])
		h := sha1.New()
		h.Write(seed)
		h.Write(h2[:])
		h3 := h.Sum(nil)
		out := make([]byte, 20)
		for i := range out {
			out[i] = h1[i] ^ h3[i]
		}
		return out
	case "caching_sha2_password":
		if useTLS {
			return append([]byte(pass), 0)
		}
		if pass == "" {
			return nil
		}
		h1 := sha256.Sum256([]byte(pass))
		h2 := sha256.Sum256(h1[:])
		h := sha256.New()
		h.Write(h2[:])
		h.Write(seed)
		h3 := h.Sum(nil)
		out := make([]byte, 32)
		for i := range out {
			out[i] = h1[i] ^ h3[i]
		}
		return out
	case "sha256_password":
		if useTLS {
			return append([]byte(pass), 0)
		}
		return nil
	default:
		if useTLS {
			return append([]byte(pass), 0)
		}
		return mysqlAuthResponse("mysql_native_password", pass, seed, useTLS)
	}
}

func mysqlErrText(p []byte) string {
	if len(p) < 3 {
		return ""
	}
	// 0xff errno(2) sqlstate marker '#' + 5 bytes + message
	msg := p[3:]
	if len(msg) > 6 && msg[0] == '#' {
		msg = msg[6:]
	}
	return string(msg)
}

func mysqlAttempt(host string, port int, user, pass string, timeout time.Duration) (attemptStatus, string) {
	conn, err := dialTimeout(host, port, timeout)
	if err != nil {
		return attemptNetErr, err.Error()
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout + 4*time.Second))

	_, payload, err := mysqlReadPacket(conn)
	if err != nil {
		return attemptNetErr, err.Error()
	}
	if len(payload) > 0 && payload[0] == 0xff {
		return attemptFail, mysqlErrText(payload)
	}
	seed, plugin, caps, ok := mysqlParseGreeting(payload)
	if !ok {
		return attemptFail, "handshake parse fail"
	}

	useTLS := false
	nextSeq := byte(1)
	if caps&0x800 != 0 {
		sslReq := make([]byte, 32)
		capsSSL := mysqlBaseCaps() | 0x800
		binary.LittleEndian.PutUint32(sslReq[0:4], capsSSL)
		binary.LittleEndian.PutUint32(sslReq[4:8], 1<<24)
		sslReq[8] = 45
		if err := mysqlWritePacket(conn, nextSeq, sslReq); err != nil {
			return attemptNetErr, err.Error()
		}
		nextSeq++
		tlsConn := tls.Client(conn, &tls.Config{InsecureSkipVerify: true, ServerName: host})
		if err := tlsConn.Handshake(); err != nil {
			return attemptFail, "tls: " + err.Error()
		}
		conn = tlsConn
		useTLS = true
	}

	authResp := mysqlAuthResponse(plugin, pass, seed, useTLS)
	clientCaps := mysqlBaseCaps()
	if useTLS {
		clientCaps |= 0x800
	}
	var b bytes.Buffer
	_ = binary.Write(&b, binary.LittleEndian, clientCaps)
	_ = binary.Write(&b, binary.LittleEndian, uint32(1<<24))
	b.WriteByte(45)
	b.Write(make([]byte, 23))
	b.WriteString(user)
	b.WriteByte(0)
	b.WriteByte(byte(len(authResp)))
	b.Write(authResp)
	b.WriteString(plugin)
	b.WriteByte(0)
	if err := mysqlWritePacket(conn, nextSeq, b.Bytes()); err != nil {
		return attemptNetErr, err.Error()
	}

	for i := 0; i < 4; i++ {
		seq, p, err := mysqlReadPacket(conn)
		if err != nil {
			return attemptNetErr, err.Error()
		}
		if len(p) == 0 {
			return attemptFail, "empty packet"
		}
		switch p[0] {
		case 0x00:
			return attemptSuccess, "mysql login ok"
		case 0xff:
			return attemptFail, mysqlErrText(p)
		case 0xfe:
			if len(p) < 2 {
				return attemptFail, "auth switch parse"
			}
			rest := p[1:]
			nul := bytes.IndexByte(rest, 0)
			if nul < 0 {
				return attemptFail, "auth switch parse"
			}
			newPlugin := string(rest[:nul])
			newSeed := bytes.TrimRight(rest[nul+1:], "\x00")
			plugin = newPlugin
			authResp = mysqlAuthResponse(plugin, pass, newSeed, useTLS)
			if err := mysqlWritePacket(conn, seq+1, authResp); err != nil {
				return attemptNetErr, err.Error()
			}
		case 0x01:
			if len(p) >= 2 && p[1] == 0x03 {
				continue // fast auth success, doi OK packet
			}
			return attemptFail, "can full auth (RSA/TLS)"
		default:
			return attemptFail, "unexpected packet"
		}
	}
	return attemptFail, "too many auth steps"
}

// ---------------- PostgreSQL ----------------

func pgReadMessage(conn net.Conn) (byte, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return 0, nil, err
	}
	typ := hdr[0]
	l := int(binary.BigEndian.Uint32(hdr[1:5]))
	if l < 4 || l > 1<<20 {
		return 0, nil, fmt.Errorf("pg message length khong hop le")
	}
	body := make([]byte, l-4)
	if _, err := io.ReadFull(conn, body); err != nil {
		return 0, nil, err
	}
	return typ, body, nil
}

func pgSendPassword(conn net.Conn, data []byte) error {
	var b bytes.Buffer
	b.WriteByte('p')
	_ = binary.Write(&b, binary.BigEndian, uint32(len(data)+4))
	b.Write(data)
	_, err := conn.Write(b.Bytes())
	return err
}

func pgErrorText(body []byte) string {
	var sev, msg string
	i := 0
	for i < len(body) {
		field := body[i]
		i++
		if field == 0 {
			break
		}
		end := bytes.IndexByte(body[i:], 0)
		if end < 0 {
			break
		}
		val := string(body[i : i+end])
		i += end + 1
		switch field {
		case 'S':
			sev = val
		case 'M':
			msg = val
		}
	}
	if sev == "" && msg == "" {
		return "error"
	}
	return strings.TrimSpace(sev + ": " + msg)
}

func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	hLen := 32
	numBlocks := (keyLen + hLen - 1) / hLen
	var out []byte
	for block := 1; block <= numBlocks; block++ {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(block))
		mac := hmac.New(sha256.New, password)
		mac.Write(salt)
		mac.Write(b[:])
		u := mac.Sum(nil)
		t := append([]byte{}, u...)
		for i := 1; i < iter; i++ {
			mac = hmac.New(sha256.New, password)
			mac.Write(u)
			u = mac.Sum(nil)
			for j := range t {
				t[j] ^= u[j]
			}
		}
		out = append(out, t...)
	}
	return out[:keyLen]
}

func hmacSHA256(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil)
}

type pgScramState struct {
	pass            string
	clientNonce     string
	clientFirstBare string
}

func pgScramStart(conn net.Conn, pass string) (*pgScramState, error) {
	raw := make([]byte, 18)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	nonce := base64.StdEncoding.EncodeToString(raw)
	st := &pgScramState{pass: pass, clientNonce: nonce, clientFirstBare: "n=,r=" + nonce}
	first := "n,," + st.clientFirstBare
	var b bytes.Buffer
	b.WriteString("SCRAM-SHA-256")
	b.WriteByte(0)
	_ = binary.Write(&b, binary.BigEndian, uint32(len(first)))
	b.WriteString(first)
	if err := pgSendPassword(conn, b.Bytes()); err != nil {
		return nil, err
	}
	return st, nil
}

func (s *pgScramState) continueMsg(conn net.Conn, serverFirst string) error {
	attrs := map[string]string{}
	for _, part := range strings.Split(serverFirst, ",") {
		if i := strings.IndexByte(part, '='); i > 0 {
			attrs[part[:i]] = part[i+1:]
		}
	}
	serverNonce := attrs["r"]
	if !strings.HasPrefix(serverNonce, s.clientNonce) {
		return fmt.Errorf("scram nonce mismatch")
	}
	salt, err := base64.StdEncoding.DecodeString(attrs["s"])
	if err != nil {
		return err
	}
	iter, err := strconv.Atoi(attrs["i"])
	if err != nil || iter <= 0 || iter > 1<<20 {
		return fmt.Errorf("scram iter khong hop le")
	}
	salted := pbkdf2SHA256([]byte(s.pass), salt, iter, 32)
	clientKey := hmacSHA256(salted, []byte("Client Key"))
	storedKey := sha256.Sum256(clientKey)
	clientFinalNoProof := "c=biws,r=" + serverNonce
	authMessage := s.clientFirstBare + "," + serverFirst + "," + clientFinalNoProof
	clientSig := hmacSHA256(storedKey[:], []byte(authMessage))
	proof := make([]byte, len(clientKey))
	for i := range proof {
		proof[i] = clientKey[i] ^ clientSig[i]
	}
	clientFinal := clientFinalNoProof + ",p=" + base64.StdEncoding.EncodeToString(proof)
	return pgSendPassword(conn, []byte(clientFinal))
}

func postgresAttempt(host string, port int, user, pass string, timeout time.Duration) (attemptStatus, string) {
	conn, err := dialTimeout(host, port, timeout)
	if err != nil {
		return attemptNetErr, err.Error()
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout + 5*time.Second))

	var payload bytes.Buffer
	_ = binary.Write(&payload, binary.BigEndian, uint32(196608))
	payload.WriteString("user\x00")
	payload.WriteString(user)
	payload.WriteByte(0)
	payload.WriteString("client_encoding\x00UTF8\x00")
	payload.WriteByte(0)
	var msg bytes.Buffer
	_ = binary.Write(&msg, binary.BigEndian, uint32(payload.Len()+4))
	msg.Write(payload.Bytes())
	if _, err := conn.Write(msg.Bytes()); err != nil {
		return attemptNetErr, err.Error()
	}

	var scram *pgScramState
	for {
		typ, body, err := pgReadMessage(conn)
		if err != nil {
			return attemptNetErr, err.Error()
		}
		switch typ {
		case 'R':
			if len(body) < 4 {
				return attemptFail, "short auth"
			}
			code := binary.BigEndian.Uint32(body[:4])
			switch code {
			case 0:
				return attemptSuccess, "postgres login ok"
			case 3:
				if err := pgSendPassword(conn, append([]byte(pass), 0)); err != nil {
					return attemptNetErr, err.Error()
				}
			case 5:
				if len(body) < 8 {
					return attemptFail, "md5 salt thieu"
				}
				salt := body[4:8]
				inner := md5.Sum([]byte(pass + user))
				hexInner := hex.EncodeToString(inner[:])
				h := md5.New()
				h.Write([]byte(hexInner))
				h.Write(salt)
				final := "md5" + hex.EncodeToString(h.Sum(nil))
				if err := pgSendPassword(conn, append([]byte(final), 0)); err != nil {
					return attemptNetErr, err.Error()
				}
			case 10:
				mechs := strings.Split(string(bytes.TrimRight(body[4:], "\x00")), "\x00")
				found := ""
				for _, m := range mechs {
					if m == "SCRAM-SHA-256" {
						found = m
						break
					}
				}
				if found == "" {
					return attemptFail, "SASL khong ho tro SCRAM-SHA-256"
				}
				scram, err = pgScramStart(conn, pass)
				if err != nil {
					return attemptNetErr, err.Error()
				}
			case 11:
				if scram == nil {
					return attemptFail, "SASL continue bat ngo"
				}
				if err := scram.continueMsg(conn, string(body[4:])); err != nil {
					return attemptNetErr, err.Error()
				}
			case 12:
				// SASL final, cho AuthenticationOk
			default:
				return attemptFail, fmt.Sprintf("auth type %d", code)
			}
		case 'E':
			return attemptFail, pgErrorText(body)
		case 'Z':
			return attemptFail, "ready without auth ok"
		}
	}
}

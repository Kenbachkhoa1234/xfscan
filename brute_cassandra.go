package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"time"
)

// ---------------- Cassandra CQL native protocol (v4/v3) ----------------

const (
	cqlReady        = 0x02
	cqlAuthenticate = 0x03
	cqlError        = 0x00
	cqlAuthResponse = 0x0f
	cqlAuthSuccess  = 0x10
	cqlStartup      = 0x01
)

func cqlString(s string) []byte {
	b := make([]byte, 2+len(s))
	binary.BigEndian.PutUint16(b[0:2], uint16(len(s)))
	copy(b[2:], s)
	return b
}

func cqlFrame(ver, opcode byte, stream uint16, body []byte) []byte {
	out := make([]byte, 9+len(body))
	out[0] = ver
	out[1] = 0
	binary.BigEndian.PutUint16(out[2:4], stream)
	out[4] = opcode
	binary.BigEndian.PutUint32(out[5:9], uint32(len(body)))
	copy(out[9:], body)
	return out
}

func cqlReadFrame(conn net.Conn) (byte, byte, []byte, error) {
	var h [9]byte
	if _, err := io.ReadFull(conn, h[:]); err != nil {
		return 0, 0, nil, err
	}
	l := int(int32(binary.BigEndian.Uint32(h[5:9])))
	if l < 0 || l > 1<<20 {
		return 0, 0, nil, fmt.Errorf("cql: frame length %d", l)
	}
	body := make([]byte, l)
	if _, err := io.ReadFull(conn, body); err != nil {
		return 0, 0, nil, err
	}
	return h[0], h[4], body, nil
}

func cqlErrorInfo(body []byte) (int32, string) {
	if len(body) < 4 {
		return 0, ""
	}
	code := int32(binary.BigEndian.Uint32(body[0:4]))
	msg := ""
	if len(body) >= 6 {
		ml := int(binary.BigEndian.Uint16(body[4:6]))
		if 6+ml <= len(body) {
			msg = string(body[6 : 6+ml])
		}
	}
	return code, msg
}

// cassandraTry: status: 0 fail, 1 success, 2 net error, 3 protocol version mismatch (retry)
func cassandraTry(host string, port int, ver byte, user, pass string, timeout time.Duration, doAuth bool) (attemptStatus, string) {
	conn, err := dialTimeout(host, port, timeout)
	if err != nil {
		return attemptNetErr, err.Error()
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout + 5*time.Second))

	startup := make([]byte, 2)
	binary.BigEndian.PutUint16(startup, 1)
	startup = append(startup, cqlString("CQL_VERSION")...)
	startup = append(startup, cqlString("4.0.0")...)
	if _, err := conn.Write(cqlFrame(ver, cqlStartup, 1, startup)); err != nil {
		return attemptNetErr, err.Error()
	}
	_, op, body, err := cqlReadFrame(conn)
	if err != nil {
		return attemptNetErr, err.Error()
	}
	switch op {
	case cqlReady:
		if doAuth {
			return attemptSuccess, "cassandra khong can auth"
		}
		return attemptSuccess, "cassandra ready (khong can auth)"
	case cqlAuthenticate:
		if !doAuth {
			return attemptFail, ""
		}
		token := append(append([]byte{0}, []byte(user)...), 0)
		token = append(token, []byte(pass)...)
		ab := make([]byte, 4+len(token))
		binary.BigEndian.PutUint32(ab[0:4], uint32(len(token)))
		copy(ab[4:], token)
		if _, err := conn.Write(cqlFrame(ver, cqlAuthResponse, 2, ab)); err != nil {
			return attemptNetErr, err.Error()
		}
		_, op, body, err = cqlReadFrame(conn)
		if err != nil {
			return attemptNetErr, err.Error()
		}
		switch op {
		case cqlAuthSuccess:
			return attemptSuccess, "cassandra AUTH_SUCCESS"
		case cqlError:
			code, msg := cqlErrorInfo(body)
			if code == 0x000A {
				return attemptFail, "__retry__"
			}
			if msg != "" {
				return attemptFail, msg
			}
			return attemptFail, fmt.Sprintf("cql error 0x%x", code)
		default:
			return attemptFail, "cassandra: phan hoi la"
		}
	case cqlError:
		code, msg := cqlErrorInfo(body)
		if code == 0x000A {
			return attemptFail, "__retry__" // protocol version khong ho tro -> thu v3
		}
		if msg != "" {
			return attemptFail, msg
		}
		return attemptFail, fmt.Sprintf("cql error 0x%x", code)
	default:
		return attemptFail, "cassandra: phan hoi la"
	}
}

func cassandraAttempt(host string, port int, user, pass string, timeout time.Duration) (attemptStatus, string) {
	if user == "" {
		return attemptFail, ""
	}
	st, detail := cassandraTry(host, port, 0x04, user, pass, timeout, true)
	if detail == "__retry__" {
		st, detail = cassandraTry(host, port, 0x03, user, pass, timeout, true)
	}
	if detail == "__retry__" {
		return attemptFail, "cql: protocol version khong ho tro"
	}
	return st, detail
}

func cassandraNoAuth(host string, port int, timeout time.Duration) (bool, string, error) {
	st, detail := cassandraTry(host, port, 0x04, "", "", timeout, false)
	if detail == "__retry__" {
		st, detail = cassandraTry(host, port, 0x03, "", "", timeout, false)
	}
	if st == attemptNetErr {
		return false, "", fmt.Errorf("%s", detail)
	}
	if st == attemptSuccess {
		return true, "cassandra khong can auth", nil
	}
	return false, detail, nil
}

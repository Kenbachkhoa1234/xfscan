package main

import (
	"fmt"
	"io"
	"time"
)

// ---------------- BER helpers (LDAP / SNMP) ----------------

func berLen(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	var b []byte
	for x := n; x > 0; x >>= 8 {
		b = append([]byte{byte(x & 0xff)}, b...)
	}
	if len(b) > 4 {
		b = b[len(b)-4:]
	}
	return append([]byte{byte(0x80 | len(b))}, b...)
}

func berTLV(tag byte, val []byte) []byte {
	out := make([]byte, 0, 1+len(val)+4)
	out = append(out, tag)
	out = append(out, berLen(len(val))...)
	out = append(out, val...)
	return out
}

func berInt(v int) []byte {
	if v == 0 {
		return berTLV(0x02, []byte{0})
	}
	neg := v < 0
	if neg {
		v = -v
	}
	var b []byte
	for x := v; x > 0; x >>= 8 {
		b = append([]byte{byte(x & 0xff)}, b...)
	}
	if !neg && b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	if neg {
		for i := range b {
			b[i] = ^b[i]
		}
		b[len(b)-1]++
		if b[0]&0x80 == 0 {
			b = append([]byte{0xff}, b...)
		}
	}
	return berTLV(0x02, b)
}

func berOctet(b []byte) []byte { return berTLV(0x04, b) }

func berSeq(parts ...[]byte) []byte {
	var v []byte
	for _, p := range parts {
		v = append(v, p...)
	}
	return berTLV(0x30, v)
}

func berReadTLV(r io.Reader) (byte, []byte, error) {
	var t [1]byte
	if _, err := io.ReadFull(r, t[:]); err != nil {
		return 0, nil, err
	}
	var l [1]byte
	if _, err := io.ReadFull(r, l[:]); err != nil {
		return 0, nil, err
	}
	n := int(l[0])
	if n&0x80 != 0 {
		cnt := n & 0x7f
		if cnt == 0 || cnt > 4 {
			return 0, nil, fmt.Errorf("ber: length khong hop le")
		}
		lb := make([]byte, cnt)
		if _, err := io.ReadFull(r, lb); err != nil {
			return 0, nil, err
		}
		n = 0
		for _, x := range lb {
			n = n<<8 | int(x)
		}
	}
	if n < 0 || n > 1<<20 {
		return 0, nil, fmt.Errorf("ber: qua lon")
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return 0, nil, err
	}
	return t[0], buf, nil
}

// berNext tach TLV tiep theo trong buffer.
func berNext(b []byte) (tag byte, val, rest []byte, err error) {
	if len(b) < 2 {
		return 0, nil, nil, fmt.Errorf("ber: short")
	}
	tag = b[0]
	i := 1
	n := int(b[i])
	i++
	if n&0x80 != 0 {
		cnt := n & 0x7f
		if cnt == 0 || cnt > 4 || i+cnt > len(b) {
			return 0, nil, nil, fmt.Errorf("ber: length")
		}
		n = 0
		for k := 0; k < cnt; k++ {
			n = n<<8 | int(b[i+k])
		}
		i += cnt
	}
	if n < 0 || i+n > len(b) {
		return 0, nil, nil, fmt.Errorf("ber: overflow")
	}
	return tag, b[i : i+n], b[i+n:], nil
}

func berIntValue(val []byte) int {
	n := 0
	for _, x := range val {
		n = n<<8 | int(x)
	}
	return n
}

// ---------------- LDAP simple bind ----------------

func ldapAttempt(host string, port int, user, pass string, timeout time.Duration) (attemptStatus, string) {
	if pass == "" {
		// simple bind voi password rong la "unauthenticated bind", khong tinh la hit
		return attemptFail, ""
	}
	conn, err := dialTimeout(host, port, timeout)
	if err != nil {
		return attemptNetErr, err.Error()
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout + 4*time.Second))
	if port == 636 || port == 3269 {
		tc, err := tlsUpgrade(conn, host, timeout)
		if err != nil {
			return attemptNetErr, "tls: " + err.Error()
		}
		conn = tc
	}

	bind := berSeq(
		berInt(1),
		berTLV(0x60, append(append(berInt(3), berOctet([]byte(user))...), berTLV(0x80, []byte(pass))...)),
	)
	if _, err := conn.Write(bind); err != nil {
		return attemptNetErr, err.Error()
	}
	_, msg, err := berReadTLV(conn)
	if err != nil {
		return attemptNetErr, err.Error()
	}
	// message: SEQUENCE { messageID INTEGER, bindResponse [APPLICATION 1] }
	_, _, rest, err := berNext(msg)
	if err != nil {
		return attemptFail, "ldap parse: " + err.Error()
	}
	tag, resp, _, err := berNext(rest)
	if err != nil || tag != 0x61 {
		return attemptFail, "ldap: khong phai bindResponse"
	}
	stmtTag, stmtVal, _, err := berNext(resp)
	if err != nil {
		return attemptFail, "ldap parse"
	}
	if stmtTag != 0x0a {
		return attemptFail, "ldap parse"
	}
	code := berIntValue(stmtVal)
	switch code {
	case 0:
		return attemptSuccess, "ldap bind ok"
	case 49:
		return attemptFail, ""
	case 32:
		return attemptFail, ""
	default:
		return attemptFail, fmt.Sprintf("ldap result %d", code)
	}
}

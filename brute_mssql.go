package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"time"
	"unicode/utf16"
)

// ---------------- MSSQL (TDS 7.4, SQL auth) ----------------

func tdsPacket(typ byte, payload []byte) []byte {
	pkt := make([]byte, 8+len(payload))
	pkt[0] = typ
	pkt[1] = 0x01 // EOM
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[6] = 1 // packet id
	copy(pkt[8:], payload)
	return pkt
}

func tdsReadResponse(conn net.Conn) ([]byte, error) {
	var all []byte
	for i := 0; i < 64; i++ {
		var h [8]byte
		if _, err := io.ReadFull(conn, h[:]); err != nil {
			return all, err
		}
		l := int(binary.BigEndian.Uint16(h[2:4]))
		if l < 8 || l > 65535 {
			return all, fmt.Errorf("tds: length khong hop le")
		}
		buf := make([]byte, l-8)
		if _, err := io.ReadFull(conn, buf); err != nil {
			return all, err
		}
		all = append(all, buf...)
		if h[1]&0x01 != 0 {
			break
		}
	}
	return all, nil
}

func utf16leBytes(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, len(u)*2)
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[i*2:], c)
	}
	return b
}

func utf16leToString(b []byte) string {
	n := len(b) / 2
	u := make([]uint16, n)
	for i := 0; i < n; i++ {
		u[i] = binary.LittleEndian.Uint16(b[i*2:])
	}
	return string(utf16.Decode(u))
}

func tdsObfuscatePassword(b []byte) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		out[i] = ((c << 4) | (c >> 4)) ^ 0xA5
	}
	return out
}

func mssqlPrelogin() []byte {
	type opt struct {
		tok  byte
		data []byte
	}
	opts := []opt{
		{0x00, []byte{0x0f, 0x00, 0x00, 0x00, 0x00, 0x00}}, // VERSION
		{0x01, []byte{0x00}},                   // ENCRYPTION: OFF
		{0x02, []byte{0x00}},                   // INSTOPT
		{0x03, []byte{0x00, 0x00, 0x00, 0x00}}, // THREADID
		{0x04, []byte{0x00}},                   // MARS
	}
	hdrLen := 5*len(opts) + 1
	off := hdrLen
	var hdr, data []byte
	for _, o := range opts {
		hdr = append(hdr, o.tok, byte(off>>8), byte(off), byte(len(o.data)>>8), byte(len(o.data)))
		data = append(data, o.data...)
		off += len(o.data)
	}
	out := make([]byte, 0, hdrLen+len(data))
	out = append(out, hdr...)
	out = append(out, 0xff)
	out = append(out, data...)
	return out
}

func mssqlLogin7(user, pass string) []byte {
	const fixed = 94
	var data []byte
	off := fixed
	putStr := func(s string, obf bool) (uint16, uint16) {
		ib := uint16(off)
		b := utf16leBytes(s)
		cch := uint16(len(b) / 2)
		if obf {
			b = tdsObfuscatePassword(b)
		}
		data = append(data, b...)
		off += len(b)
		return ib, cch
	}
	emptyOff := uint16(off)

	h := make([]byte, fixed)
	binary.LittleEndian.PutUint32(h[4:8], 0x74000004) // TDS 7.4
	binary.LittleEndian.PutUint32(h[8:12], 4096)
	h[24] = 0xE0 // OptionFlags1
	h[25] = 0x03 // OptionFlags2
	binary.LittleEndian.PutUint32(h[32:36], 0x00000409)

	putPair := func(at int, ib, cch uint16) {
		binary.LittleEndian.PutUint16(h[at:at+2], ib)
		binary.LittleEndian.PutUint16(h[at+2:at+4], cch)
	}
	ib, cch := putStr("netprobe", false)
	putPair(36, ib, cch)
	ib, cch = putStr(user, false)
	putPair(40, ib, cch)
	ib, cch = putStr(pass, true)
	putPair(44, ib, cch)
	ib, cch = putStr("netprobe", false)
	putPair(48, ib, cch)
	ib, cch = putStr("", false)
	putPair(52, ib, cch) // ServerName
	putPair(56, emptyOff, 0)
	ib, cch = putStr("netprobe", false)
	putPair(60, ib, cch)
	ib, cch = putStr("", false)
	putPair(64, ib, cch)
	ib, cch = putStr("", false)
	putPair(68, ib, cch)
	putPair(78, emptyOff, 0)
	putPair(82, emptyOff, 0)
	putPair(86, emptyOff, 0)
	// cbSSPILong at 90 = 0

	total := fixed + len(data)
	binary.LittleEndian.PutUint32(h[0:4], uint32(total))
	return append(h, data...)
}

// mssqlParseResponse doc token TDS: ERROR=0xAA, INFO=0xAB, LOGINACK=0xAD,
// ENVCHANGE=0xE3, RETURNSTATUS=0x79, DONE=0xFD/0xFE/0xFF.
func mssqlParseResponse(p []byte) (ok bool, errNum uint32, msg string) {
	i := 0
	loginack := false
	for i < len(p) {
		tok := p[i]
		i++
		switch tok {
		case 0xAA:
			if i+2 > len(p) {
				return false, 0, ""
			}
			l := int(binary.LittleEndian.Uint16(p[i : i+2]))
			i += 2
			if l < 6 || i+l > len(p) {
				return false, 0, ""
			}
			num := binary.LittleEndian.Uint32(p[i : i+4])
			m := ""
			if l >= 8 {
				mlen := int(binary.LittleEndian.Uint16(p[i+6 : i+8]))
				if i+8+mlen*2 <= i+l {
					m = utf16leToString(p[i+8 : i+8+mlen*2])
				}
			}
			return false, num, m
		case 0xAD:
			if i+2 > len(p) {
				return loginack, 0, ""
			}
			l := int(binary.LittleEndian.Uint16(p[i : i+2]))
			i += 2
			if l < 0 || i+l > len(p) {
				return true, 0, ""
			}
			i += l
			loginack = true
		case 0xE3, 0xAB:
			if i+2 > len(p) {
				return loginack, 0, ""
			}
			l := int(binary.LittleEndian.Uint16(p[i : i+2]))
			i += 2
			if l < 0 || i+l > len(p) {
				return loginack, 0, ""
			}
			i += l
		case 0x79:
			if i+4 > len(p) {
				return loginack, 0, ""
			}
			i += 4
		case 0xFD, 0xFE, 0xFF:
			if loginack {
				return true, 0, ""
			}
			return false, 0, ""
		default:
			if loginack {
				return true, 0, fmt.Sprintf("token 0x%02x", tok)
			}
			return false, 0, fmt.Sprintf("token 0x%02x", tok)
		}
	}
	return loginack, 0, ""
}

func mssqlAttempt(host string, port int, user, pass string, timeout time.Duration) (attemptStatus, string) {
	if user == "" {
		return attemptFail, ""
	}
	conn, err := dialTimeout(host, port, timeout)
	if err != nil {
		return attemptNetErr, err.Error()
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout + 6*time.Second))

	if _, err := conn.Write(tdsPacket(0x12, mssqlPrelogin())); err != nil {
		return attemptNetErr, err.Error()
	}
	if _, err := tdsReadResponse(conn); err != nil {
		return attemptNetErr, "prelogin: " + err.Error()
	}
	if _, err := conn.Write(tdsPacket(0x10, mssqlLogin7(user, pass))); err != nil {
		return attemptNetErr, err.Error()
	}
	resp, err := tdsReadResponse(conn)
	if err != nil {
		return attemptNetErr, "login: " + err.Error()
	}
	ok, num, msg := mssqlParseResponse(resp)
	if ok {
		return attemptSuccess, "mssql login ok"
	}
	detail := ""
	if num != 0 {
		detail = fmt.Sprintf("err %d", num)
		if msg != "" {
			detail += " " + msg
		}
	}
	return attemptFail, detail
}

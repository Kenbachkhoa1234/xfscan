package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"time"
)

// ---------------- Kafka SASL PLAIN (plaintext listener) ----------------

func kafkaRequest(apiKey, apiVer int16, corr int32, body []byte) []byte {
	clientID := []byte("netprobe")
	size := 2 + 2 + 4 + 2 + len(clientID) + len(body)
	buf := make([]byte, 4+size)
	binary.BigEndian.PutUint32(buf[0:4], uint32(size))
	binary.BigEndian.PutUint16(buf[4:6], uint16(apiKey))
	binary.BigEndian.PutUint16(buf[6:8], uint16(apiVer))
	binary.BigEndian.PutUint32(buf[8:12], uint32(corr))
	binary.BigEndian.PutUint16(buf[12:14], uint16(len(clientID)))
	copy(buf[14:], clientID)
	copy(buf[14+len(clientID):], body)
	return buf
}

func kafkaReadResponse(conn net.Conn) (int32, []byte, error) {
	var h [4]byte
	if _, err := io.ReadFull(conn, h[:]); err != nil {
		return 0, nil, err
	}
	l := int(int32(binary.BigEndian.Uint32(h[:])))
	if l < 4 || l > 1<<22 {
		return 0, nil, fmt.Errorf("kafka: frame length %d", l)
	}
	buf := make([]byte, l)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return 0, nil, err
	}
	return int32(binary.BigEndian.Uint32(buf[0:4])), buf[4:], nil
}

func kafkaString(s string) []byte {
	b := make([]byte, 2+len(s))
	binary.BigEndian.PutUint16(b[0:2], uint16(len(s)))
	copy(b[2:], s)
	return b
}

func kafkaErrorName(code int16) string {
	switch code {
	case 0:
		return "none"
	case 33:
		return "unsupported sasl mechanism"
	case 34:
		return "illegal sasl state"
	case 35:
		return "unsupported version"
	case 58:
		return "sasl authentication failed"
	default:
		return fmt.Sprintf("error %d", code)
	}
}

// kafkaAttempt: SaslHandshake v0 + SaslAuthenticate v0 voi PLAIN.
func kafkaAttempt(host string, port int, user, pass string, timeout time.Duration) (attemptStatus, string) {
	if user == "" {
		return attemptFail, ""
	}
	conn, err := dialTimeout(host, port, timeout)
	if err != nil {
		return attemptNetErr, err.Error()
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout + 5*time.Second))

	// 1) SaslHandshake (api 17, v0)
	if _, err := conn.Write(kafkaRequest(17, 0, 1, kafkaString("PLAIN"))); err != nil {
		return attemptNetErr, err.Error()
	}
	corr, body, err := kafkaReadResponse(conn)
	if err != nil {
		return kafkaClassify(err)
	}
	if corr != 1 {
		return attemptFail, "kafka: sai correlation id"
	}
	if len(body) < 2 {
		return attemptFail, "kafka: handshake response ngan"
	}
	code := int16(binary.BigEndian.Uint16(body[0:2]))
	if code != 0 {
		return attemptFail, "kafka handshake: " + kafkaErrorName(code)
	}

	// 2) SaslAuthenticate (api 36, v0) voi token PLAIN: \0user\0pass
	token := append(append([]byte{0}, []byte(user)...), 0)
	token = append(token, []byte(pass)...)
	ab := make([]byte, 4+len(token))
	binary.BigEndian.PutUint32(ab[0:4], uint32(len(token)))
	copy(ab[4:], token)
	if _, err := conn.Write(kafkaRequest(36, 0, 2, ab)); err != nil {
		// broker dong ngay sau handshake co the do tu choi / khong ho tro
		return attemptFail, "kafka: " + err.Error()
	}
	corr, body, err = kafkaReadResponse(conn)
	if err != nil {
		return kafkaClassify(err)
	}
	if corr != 2 {
		return attemptFail, "kafka: sai correlation id"
	}
	if len(body) < 2 {
		return attemptFail, "kafka: auth response ngan"
	}
	code = int16(binary.BigEndian.Uint16(body[0:2]))
	if code == 0 {
		return attemptSuccess, "kafka SASL PLAIN ok"
	}
	detail := "kafka auth: " + kafkaErrorName(code)
	if len(body) >= 4 {
		mlen := int16(binary.BigEndian.Uint16(body[2:4]))
		if mlen > 0 && 4+int(mlen) <= len(body) {
			detail += " | " + string(body[4:4+int(mlen)])
		}
	}
	return attemptFail, detail
}

func kafkaClassify(err error) (attemptStatus, string) {
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		return attemptNetErr, "kafka: timeout"
	}
	return attemptNetErr, "kafka: " + err.Error()
}

// kafkaNoAuth: ApiVersions + Metadata khong SASL. Neu broker yeu cau SASL,
// no se dong ket noi / khong tra metadata.
func kafkaNoAuth(host string, port int, timeout time.Duration) (bool, string, error) {
	conn, err := dialTimeout(host, port, timeout)
	if err != nil {
		return false, "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout + 2*time.Second))

	// ApiVersions v0 (api 18)
	if _, err := conn.Write(kafkaRequest(18, 0, 10, nil)); err != nil {
		return false, "", err
	}
	corr, body, err := kafkaReadResponse(conn)
	if err != nil || corr != 10 {
		return false, "", err
	}
	if len(body) >= 2 {
		code := int16(binary.BigEndian.Uint16(body[0:2]))
		if code == 35 { // unsupported version -> thu v0 khong hop voi broker cu
			return false, "", nil
		}
	}

	// Metadata v0 (api 3): topics = empty array
	mb := make([]byte, 4)
	binary.BigEndian.PutUint32(mb, 0)
	if _, err := conn.Write(kafkaRequest(3, 0, 11, mb)); err != nil {
		return false, "", err
	}
	corr, _, err = kafkaReadResponse(conn)
	if err != nil {
		return false, "", err
	}
	if corr == 11 {
		return true, "kafka khong yeu cau SASL (metadata doc duoc)", nil
	}
	return false, "", nil
}

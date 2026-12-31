package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"
)

// ---------------- MQTT 3.1.1 CONNECT ----------------

func mqttAppendString(b []byte, s string) []byte {
	var l [2]byte
	binary.BigEndian.PutUint16(l[:], uint16(len(s)))
	b = append(b, l[:]...)
	return append(b, s...)
}

func mqttRemLen(n int) []byte {
	var out []byte
	for {
		d := byte(n % 128)
		n /= 128
		if n > 0 {
			d |= 0x80
		}
		out = append(out, d)
		if n == 0 {
			break
		}
	}
	return out
}

func mqttConnectPacket(user, pass string, withCreds bool) []byte {
	var body []byte
	body = append(body, 0x00, 0x04, 'M', 'Q', 'T', 'T', 0x04) // "MQTT", level 4
	flags := byte(0x02)                                       // clean session
	if withCreds {
		flags |= 0xC0
	}
	body = append(body, flags, 0x00, 0x3C) // keepalive 60s
	body = mqttAppendString(body, "netprobe")
	if withCreds {
		body = mqttAppendString(body, user)
		body = mqttAppendString(body, pass)
	}
	out := []byte{0x10}
	out = append(out, mqttRemLen(len(body))...)
	return append(out, body...)
}

func mqttReadConnack(conn net.Conn, timeout time.Duration) (byte, error) {
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	var h [2]byte
	if _, err := io.ReadFull(conn, h[:]); err != nil {
		return 0, err
	}
	if h[0]&0xf0 != 0x20 {
		return 0, fmt.Errorf("mqtt: khong phai CONNACK")
	}
	rem := 0
	mult := 1
	idx := 1
	for {
		if idx > 4 {
			return 0, fmt.Errorf("mqtt: remaining length")
		}
		rem += int(h[1]&0x7f) * mult
		if h[1]&0x80 == 0 {
			break
		}
		if _, err := io.ReadFull(conn, h[1:2]); err != nil {
			return 0, err
		}
		mult *= 128
		idx++
	}
	if rem < 2 || rem > 4096 {
		return 0, fmt.Errorf("mqtt: connack len %d", rem)
	}
	payload := make([]byte, rem)
	if _, err := io.ReadFull(conn, payload); err != nil {
		return 0, err
	}
	return payload[1], nil // payload[0]=session present, payload[1]=return code
}

func mqttAttempt(host string, port int, user, pass string, timeout time.Duration) (attemptStatus, string) {
	conn, err := dialTimeout(host, port, timeout)
	if err != nil {
		return attemptNetErr, err.Error()
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout + 3*time.Second))
	if _, err := conn.Write(mqttConnectPacket(user, pass, true)); err != nil {
		return attemptNetErr, err.Error()
	}
	code, err := mqttReadConnack(conn, timeout)
	if err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			return attemptNetErr, "mqtt: timeout"
		}
		// broker dong ket noi ngay -> thuong la tu choi credential
		return attemptFail, "mqtt: " + err.Error()
	}
	if code == 0 {
		return attemptSuccess, "mqtt CONNECT ok"
	}
	return attemptFail, fmt.Sprintf("mqtt connack code %d", code)
}

func mqttNoAuth(host string, port int, timeout time.Duration) (bool, string, error) {
	conn, err := dialTimeout(host, port, timeout)
	if err != nil {
		return false, "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout + 2*time.Second))
	if _, err := conn.Write(mqttConnectPacket("", "", false)); err != nil {
		return false, "", err
	}
	code, err := mqttReadConnack(conn, timeout)
	if err != nil {
		return false, "", err
	}
	if code == 0 {
		return true, "mqtt cho phep anonymous", nil
	}
	return false, fmt.Sprintf("mqtt connack code %d", code), nil
}

func mqttPortString(p int) string { return strconv.Itoa(p) }

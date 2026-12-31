package main

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---------------- SNMP v1/v2c GET (sysDescr.0) ----------------

var snmpSysDescrOID = []byte{0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00}

func snmpGetPacket(community string, v2c bool, reqID int) []byte {
	version := 0
	if v2c {
		version = 1
	}
	varbind := berSeq(
		berTLV(0x06, snmpSysDescrOID),
		berTLV(0x05, nil), // NULL
	)
	pdu := berTLV(0xa0, append(append(append(
		berInt(reqID),
		berInt(0)...),
		berInt(0)...),
		berSeq(varbind)...))
	return berSeq(berInt(version), berOctet([]byte(community)), pdu)
}

func snmpParseResponse(pkt []byte) (sysDescr string, errStatus int, ok bool) {
	tag, seq, _, err := berNext(pkt)
	if err != nil || tag != 0x30 {
		return "", 0, false
	}
	_, ver, rest, err := berNext(seq)
	if err != nil {
		return "", 0, false
	}
	_ = ver
	ctag, _, rest2, err := berNext(rest)
	if err != nil || ctag != 0x04 {
		return "", 0, false
	}
	ptag, pdu, _, err := berNext(rest2)
	if err != nil || (ptag != 0xa2 && ptag != 0xa0) {
		return "", 0, false
	}
	_, _, p, err := berNext(pdu) // request-id
	if err != nil {
		return "", 0, false
	}
	etag, eval, p, err := berNext(p)
	if err != nil || etag != 0x02 {
		return "", 0, false
	}
	errStatus = berIntValue(eval)
	_, _, p, err = berNext(p) // error-index
	if err != nil {
		return "", errStatus, false
	}
	vtag, vlist, _, err := berNext(p)
	if err != nil || vtag != 0x30 {
		return "", errStatus, false
	}
	vt, vb, _, err := berNext(vlist)
	if err != nil || vt != 0x30 {
		return "", errStatus, false
	}
	ot, _, rest3, err := berNext(vb) // OID
	if err != nil || ot != 0x06 {
		return "", errStatus, false
	}
	_, val, _, err := berNext(rest3)
	if err != nil {
		return "", errStatus, false
	}
	if errStatus != 0 {
		return "", errStatus, false
	}
	return sanitizeBanner(val), 0, true
}

// snmpGet gui 1 GET, tra ve sysDescr neu community dung.
func snmpGet(host string, port int, community string, timeout time.Duration) (string, bool) {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	conn, err := net.DialTimeout("udp", addr, timeout)
	if err != nil {
		return "", false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	req := snmpGetPacket(community, true, 0x1234)
	if _, err := conn.Write(req); err != nil {
		return "", false
	}
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil || n <= 0 {
		return "", false
	}
	desc, status, ok := snmpParseResponse(buf[:n])
	if !ok || status != 0 {
		return "", false
	}
	return desc, true
}

func snmpAttempt(host string, port int, pass string, timeout time.Duration) (attemptStatus, string) {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	conn, err := net.DialTimeout("udp", addr, timeout)
	if err != nil {
		return attemptNetErr, err.Error()
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	// thu v2c truoc, timeout thi thu v1
	for _, v2c := range []bool{true, false} {
		_ = conn.SetDeadline(time.Now().Add(timeout))
		req := snmpGetPacket(pass, v2c, 0x1234)
		if _, err := conn.Write(req); err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return attemptNetErr, err.Error()
		}
		buf := make([]byte, 2048)
		n, err := conn.Read(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue // sai community hoac khong reply -> thu tiep
			}
			return attemptFail, ""
		}
		if n > 0 {
			desc, status, ok := snmpParseResponse(buf[:n])
			if ok && status == 0 {
				d := "snmp community chap nhan"
				if desc != "" {
					b := desc
					if len(b) > 120 {
						b = b[:120]
					}
					d += " | " + b
				}
				return attemptSuccess, d
			}
			return attemptFail, ""
		}
	}
	return attemptFail, ""
}

// discoverSNMP: thu community public/private tren UDP 161 cho tung target.
// Tra ve Result de dua vao pipeline (service=snmp, banner=sysDescr).
func discoverSNMP(cfg *Config, targets []string) []Result {
	if len(targets) == 0 {
		return nil
	}
	workers := 64
	if len(targets) < workers {
		workers = len(targets)
	}
	timeout := cfg.Timeout
	if timeout > 1500*time.Millisecond {
		timeout = 1500 * time.Millisecond
	}
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}
	in := make(chan string)
	out := make(chan Result)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for h := range in {
				for _, com := range []string{"public", "private"} {
					if desc, ok := snmpGet(h, 161, com, timeout); ok {
						out <- Result{Host: h, Port: 161, Service: "snmp", Banner: desc, Device: snmpDevice(desc)}
						break
					}
				}
			}
		}()
	}
	go func() {
		for _, t := range targets {
			in <- t
		}
		close(in)
		wg.Wait()
		close(out)
	}()
	var res []Result
	for r := range out {
		res = append(res, r)
		if !cfg.Silent {
			fmt.Printf("%s %s:161 open (udp snmp)\n", green(cfg, "[+]"), r.Host)
		}
	}
	return res
}

func snmpDevice(desc string) string {
	lb := strings.ToLower(desc)
	switch {
	case strings.Contains(lb, "hikvision"):
		return "Hikvision"
	case strings.Contains(lb, "dahua"):
		return "Dahua"
	case strings.Contains(lb, "ezviz"):
		return "EZVIZ (camera/IoT)"
	case strings.Contains(lb, "zte"):
		return "ZTE"
	case strings.Contains(lb, "routeros"), strings.Contains(lb, "mikrotik"):
		return "MikroTik"
	case strings.Contains(lb, "cisco"):
		return "Cisco"
	case strings.Contains(lb, "synology"):
		return "Synology"
	case strings.Contains(lb, "qnap"):
		return "QNAP"
	case strings.Contains(lb, "linux"):
		return "Linux host"
	}
	return "SNMP device"
}

package main

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"crypto/rc4"
	"golang.org/x/crypto/md4"
)

// ---------------- RDP / CredSSP (NLA) NTLMv2 ----------------

const (
	ntlmNegotiateUnicode   = 0x00000001
	ntlmRequestTarget      = 0x00000004
	ntlmNegotiateSign      = 0x00000010
	ntlmNegotiateSeal      = 0x00000020
	ntlmNegotiateNTLM      = 0x00000200
	ntlmNegotiateAlwaysSgn = 0x00008000
	ntlmNegotiateExtSess   = 0x00080000
	ntlmNegotiateTargetInf = 0x00800000
	ntlmNegotiate128       = 0x20000000
	ntlmNegotiateKeyExch   = 0x40000000
	ntlmNegotiate56        = 0x80000000

	ntlmType1Flags = ntlmNegotiate56 | ntlmNegotiate128 | ntlmNegotiateKeyExch |
		ntlmNegotiateTargetInf | ntlmNegotiateExtSess | ntlmNegotiateAlwaysSgn |
		ntlmNegotiateNTLM | ntlmNegotiateSeal | ntlmNegotiateSign |
		ntlmRequestTarget | ntlmNegotiateUnicode

	rdpNegTypeRsp  = 2
	rdpNegTypeFail = 3
)

func ntlmType1Message() []byte {
	b := make([]byte, 32)
	copy(b, "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(b[8:12], 1)
	binary.LittleEndian.PutUint32(b[12:16], ntlmType1Flags)
	return b
}

func spnegoNegTokenInit(mechToken []byte) []byte {
	oidSPNEGO := []byte{0x2b, 0x06, 0x01, 0x05, 0x05, 0x02}
	oidNTLM := []byte{0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a}
	mechTypes := berTLV(0xa0, berSeq(berTLV(0x06, oidNTLM)))
	mechTokenField := berTLV(0xa2, berOctet(mechToken))
	negInit := berTLV(0xa0, berSeq(mechTypes, mechTokenField))
	payload := append(berTLV(0x06, oidSPNEGO), negInit...)
	return berTLV(0x60, payload)
}

func spnegoNegTokenResp(responseToken []byte) []byte {
	return berTLV(0xa1, berSeq(berTLV(0xa2, berOctet(responseToken))))
}

func tsRequestEncode(negoToken, pubKeyAuth []byte) []byte {
	parts := [][]byte{berTLV(0xa0, berInt(6))}
	if len(negoToken) > 0 {
		item := berSeq(berTLV(0xa0, berOctet(negoToken)))
		parts = append(parts, berTLV(0xa1, berSeq(berSeq(item))))
	}
	if len(pubKeyAuth) > 0 {
		parts = append(parts, berTLV(0xa3, berOctet(pubKeyAuth)))
	}
	return berSeq(parts...)
}

// findOctetInTLV: tim OCTET STRING (0x04) dau tien trong mot vung TLV long nhau.
func findOctetInTLV(b []byte) []byte {
	for len(b) > 0 {
		tag, val, rest, err := berNext(b)
		if err != nil {
			return nil
		}
		if tag == 0x04 {
			return val
		}
		if tag&0x20 != 0 {
			if out := findOctetInTLV(val); out != nil {
				return out
			}
		}
		b = rest
	}
	return nil
}

type tsMsg struct {
	negoToken  []byte
	pubKeyAuth []byte
	errCode    uint32
	hasErr     bool
	version    int
}

// tsRequestDecode nhan content cua SEQUENCE TSRequest (tag 0x30 da bi strip).
func tsRequestDecode(content []byte) (*tsMsg, error) {
	m := &tsMsg{}
	b := content
	for len(b) > 0 {
		tag, val, rest, err := berNext(b)
		if err != nil {
			return nil, err
		}
		switch tag {
		case 0xa0: // version [0] INTEGER
			if _, v, _, err := berNext(val); err == nil && len(v) > 0 {
				m.version = berIntValue(v)
			}
		case 0xa1: // negoTokens [1] NegoData
			m.negoToken = findOctetInTLV(val)
		case 0xa3: // pubKeyAuth [3] OCTET STRING
			m.pubKeyAuth = findOctetInTLV(val)
		case 0xa4: // errorCode [4] INTEGER
			if _, v, _, err := berNext(val); err == nil && len(v) > 0 {
				m.hasErr = true
				m.errCode = uint32(berIntValue(v))
			}
		}
		b = rest
	}
	return m, nil
}

func rdpReadTS(br *bufio.Reader) (*tsMsg, error) {
	tag, val, err := berReadTLV(br)
	if err != nil {
		return nil, err
	}
	if tag != 0x30 {
		return nil, fmt.Errorf("tsrequest: tag 0x%x", tag)
	}
	return tsRequestDecode(val)
}

type ntlmChallenge struct {
	flags       uint32
	challenge   [8]byte
	targetInfo  []byte
	timestamp   [8]byte
	hasTimeFrom bool
}

func ntlmParseType2(msg []byte) (*ntlmChallenge, error) {
	if len(msg) < 48 || !bytes.HasPrefix(msg, []byte("NTLMSSP\x00")) || binary.LittleEndian.Uint32(msg[8:12]) != 2 {
		return nil, fmt.Errorf("ntlm: challenge khong hop le")
	}
	c := &ntlmChallenge{}
	c.flags = binary.LittleEndian.Uint32(msg[20:24])
	copy(c.challenge[:], msg[24:32])
	tiLen := int(binary.LittleEndian.Uint16(msg[40:42]))
	tiOff := int(binary.LittleEndian.Uint32(msg[44:48]))
	if tiLen > 0 && tiOff >= 0 && tiOff+tiLen <= len(msg) {
		c.targetInfo = msg[tiOff : tiOff+tiLen]
		c.parseTargetInfo()
	}
	return c, nil
}

func (c *ntlmChallenge) parseTargetInfo() {
	b := c.targetInfo
	for len(b) >= 4 {
		id := binary.LittleEndian.Uint16(b[0:2])
		l := int(binary.LittleEndian.Uint16(b[2:4]))
		b = b[4:]
		if id == 0 {
			break
		}
		if l < 0 || l > len(b) {
			break
		}
		if id == 7 && l == 8 {
			copy(c.timestamp[:], b[:8])
			c.hasTimeFrom = true
		}
		b = b[l:]
	}
}

func hmacMD5sum(key, data []byte) []byte {
	h := hmac.New(md5.New, key)
	h.Write(data)
	return h.Sum(nil)
}

func ntlmHash(pass string) []byte {
	h := md4.New()
	h.Write(utf16leBytes(pass))
	return h.Sum(nil)
}

func ntlmV2Key(user, domain, pass string) []byte {
	return hmacMD5sum(ntlmHash(pass), append(utf16leBytes(strings.ToUpper(user)), utf16leBytes(domain)...))
}

func rc4xor(key, data []byte) []byte {
	c, err := rc4.NewCipher(key)
	if err != nil {
		return nil
	}
	out := make([]byte, len(data))
	c.XORKeyStream(out, data)
	return out
}

// ntlmBuildType3: dung AUTHENTICATE_MESSAGE (NTLMv2) + exported session key.
func ntlmBuildType3(chal *ntlmChallenge, user, domain, pass string) (auth []byte, exported []byte, flags uint32, err error) {
	flags = ntlmType1Flags
	mask := uint32(ntlmNegotiateExtSess | ntlmNegotiate128 | ntlmNegotiateKeyExch | ntlmNegotiateSeal | ntlmNegotiateSign | ntlmNegotiateAlwaysSgn)
	flags &^= ^chal.flags & mask

	userBytes := utf16leBytes(user)
	domBytes := utf16leBytes(domain)
	hostBytes := utf16leBytes("netprobe")
	ntowfv2 := ntlmV2Key(user, domain, pass)

	clientChallenge := make([]byte, 8)
	_, _ = rand.Read(clientChallenge)

	ts := chal.timestamp[:]
	if !chal.hasTimeFrom {
		now := time.Now().Unix() + 11644473600
		binary.LittleEndian.PutUint64(ts, uint64(now)*10000000)
	}
	ti := chal.targetInfo
	if len(ti) == 0 {
		ti = []byte{0, 0, 0, 0}
	} else if len(ti) < 4 || ti[len(ti)-4] != 0 || ti[len(ti)-3] != 0 || ti[len(ti)-2] != 0 || ti[len(ti)-1] != 0 {
		ti = append(append([]byte{}, ti...), 0, 0, 0, 0)
	}

	blob := make([]byte, 0, 28+len(ti))
	blob = append(blob, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
	blob = append(blob, ts...)
	blob = append(blob, clientChallenge...)
	blob = append(blob, 0, 0, 0, 0)
	blob = append(blob, ti...)

	proof := hmacMD5sum(ntowfv2, append(append([]byte{}, chal.challenge[:]...), blob...))
	ntResp := append(append([]byte{}, proof...), blob...)
	lmResp := append(hmacMD5sum(ntowfv2, append(append([]byte{}, chal.challenge[:]...), clientChallenge...)), clientChallenge...)
	sessionBaseKey := hmacMD5sum(ntowfv2, proof)

	var encSessKey []byte
	if flags&ntlmNegotiateKeyExch != 0 {
		exported = make([]byte, 16)
		_, _ = rand.Read(exported)
		encSessKey = rc4xor(sessionBaseKey, exported)
	} else {
		exported = sessionBaseKey
	}

	// Header 64 bytes + payload.
	payload := make([]byte, 0, len(domBytes)+len(userBytes)+len(hostBytes)+len(lmResp)+len(ntResp)+len(encSessKey))
	base := 64
	appendField := func(b []byte) (int, int, int) {
		off := base + len(payload)
		payload = append(payload, b...)
		return len(b), len(b), off
	}
	lmLen, lmMax, lmOff := appendField(lmResp)
	ntLen, ntMax, ntOff := appendField(ntResp)
	domLen, domMax, domOff := appendField(domBytes)
	usrLen, usrMax, usrOff := appendField(userBytes)
	hstLen, hstMax, hstOff := appendField(hostBytes)
	skLen, skMax, skOff := appendField(encSessKey)

	head := make([]byte, 64)
	copy(head, "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(head[8:12], 3)
	putBuf := func(at int, l, m, o int) {
		binary.LittleEndian.PutUint16(head[at:at+2], uint16(l))
		binary.LittleEndian.PutUint16(head[at+2:at+4], uint16(m))
		binary.LittleEndian.PutUint32(head[at+4:at+8], uint32(o))
	}
	putBuf(12, lmLen, lmMax, lmOff)
	putBuf(20, ntLen, ntMax, ntOff)
	putBuf(28, domLen, domMax, domOff)
	putBuf(36, usrLen, usrMax, usrOff)
	putBuf(44, hstLen, hstMax, hstOff)
	putBuf(52, skLen, skMax, skOff)
	binary.LittleEndian.PutUint32(head[60:64], flags)

	auth = append(head, payload...)
	return auth, exported, flags, nil
}

func ntlmSealKeys(flags uint32, exported []byte) (signKey, sealKey []byte) {
	signConst := []byte("session key to client-to-server signing key magic constant\x00")
	sealConst := []byte("session key to client-to-server sealing key magic constant\x00")
	if flags&ntlmNegotiateExtSess == 0 {
		return exported, exported
	}
	h := md5.Sum(append(append([]byte{}, exported...), signConst...))
	signKey = h[:]
	sk := exported
	if flags&ntlmNegotiate128 == 0 {
		if flags&ntlmNegotiate56 != 0 && len(sk) > 7 {
			sk = sk[:7]
		} else if len(sk) > 5 {
			sk = sk[:5]
		}
	}
	h2 := md5.Sum(append(append([]byte{}, sk...), sealConst...))
	sealKey = h2[:]
	return signKey, sealKey
}

// ntlmSealMessage: SEAL + SIGN (extended session security).
func ntlmSealMessage(flags uint32, signKey, sealKey []byte, seq uint32, plain []byte, stream *rc4.Cipher) []byte {
	ct := make([]byte, len(plain))
	stream.XORKeyStream(ct, plain)

	seqLE := make([]byte, 4)
	binary.LittleEndian.PutUint32(seqLE, seq)
	mac := hmacMD5sum(signKey, append(seqLE, plain...))
	checksum := mac[:8]
	if flags&ntlmNegotiateKeyExch != 0 {
		enc := make([]byte, 8)
		stream.XORKeyStream(enc, checksum)
		checksum = enc
	}
	sig := make([]byte, 16)
	binary.LittleEndian.PutUint32(sig[0:4], 1)
	copy(sig[4:12], checksum)
	binary.LittleEndian.PutUint32(sig[12:16], seq)
	return append(sig, ct...)
}

func rdpNegotiate(conn net.Conn) (negType byte, selectedOrFail uint32, hasNeg bool, err error) {
	req := []byte{
		0x03, 0x00, 0x00, 0x13,
		0x0e, 0xe0,
		0x00, 0x00, 0x00, 0x00, 0x00,
		0x01, 0x00, 0x08, 0x00,
		0x03, 0x00, 0x00, 0x00, // PROTOCOL_SSL | PROTOCOL_HYBRID
	}
	if _, err := conn.Write(req); err != nil {
		return 0, 0, false, err
	}
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return 0, 0, false, err
	}
	if hdr[0] != 0x03 {
		return 0, 0, false, fmt.Errorf("rdp: khong phai TPKT")
	}
	l := int(binary.BigEndian.Uint16(hdr[2:4]))
	if l < 11 || l > 4096 {
		return 0, 0, false, fmt.Errorf("rdp: TPKT length %d", l)
	}
	body := make([]byte, l-4)
	if _, err := io.ReadFull(conn, body); err != nil {
		return 0, 0, false, err
	}
	if len(body) < 2 || body[1] != 0xd0 {
		return 0, 0, false, fmt.Errorf("rdp: khong phai Connection Confirm")
	}
	if len(body) >= 15 {
		nt := body[7]
		if nt == rdpNegTypeRsp || nt == rdpNegTypeFail {
			return nt, binary.LittleEndian.Uint32(body[11:15]), true, nil
		}
	}
	return 0, 0, false, nil
}

func rdpDialAndPrepare(host string, port int, timeout time.Duration) (net.Conn, *tls.Conn, byte, uint32, error) {
	conn, err := dialTimeout(host, port, timeout)
	if err != nil {
		return nil, nil, 0, 0, err
	}
	_ = conn.SetDeadline(time.Now().Add(timeout + 8*time.Second))
	nt, val, has, err := rdpNegotiate(conn)
	if err != nil {
		conn.Close()
		return nil, nil, 0, 0, err
	}
	if !has {
		conn.Close()
		return nil, nil, 0, 0, fmt.Errorf("rdp: server khong tra negotiation")
	}
	if nt == rdpNegTypeFail {
		conn.Close()
		return nil, nil, nt, val, fmt.Errorf("rdp: negotiation failure code %d", val)
	}
	if val&2 == 0 {
		conn.Close()
		return nil, nil, nt, val, fmt.Errorf("rdp: server khong chon NLA (protocol=%d)", val)
	}
	tc := tls.Client(conn, &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         host,
		MinVersion:         tls.VersionTLS10,
	})
	if err := tc.Handshake(); err != nil {
		conn.Close()
		return nil, nil, nt, val, fmt.Errorf("rdp tls: %v", err)
	}
	return conn, tc, nt, val, nil
}

func ntStatusName(code uint32) string {
	switch code {
	case 0xC000006D:
		return "STATUS_LOGON_FAILURE"
	case 0xC000006A:
		return "STATUS_WRONG_PASSWORD"
	case 0xC0000064:
		return "STATUS_NO_SUCH_USER"
	case 0xC0000234:
		return "STATUS_ACCOUNT_LOCKED_OUT"
	case 0xC0000072:
		return "STATUS_ACCOUNT_DISABLED"
	case 0xC0000071:
		return "STATUS_PASSWORD_EXPIRED"
	case 0xC000015B:
		return "STATUS_LOGON_TYPE_NOT_GRANTED"
	case 0xC000005E:
		return "STATUS_NO_LOGON_SERVERS"
	case 0xC000006F:
		return "STATUS_INVALID_LOGON_HOURS"
	case 0xC0000070:
		return "STATUS_INVALID_WORKSTATION"
	}
	return fmt.Sprintf("0x%08x", code)
}

func rdpAttempt(host string, port int, user, pass string, timeout time.Duration) (attemptStatus, string) {
	domain := ""
	uname := user
	if i := strings.IndexAny(user, "\\/"); i > 0 && i < len(user)-1 {
		domain = user[:i]
		uname = user[i+1:]
	}
	conn, tc, _, _, err := rdpDialAndPrepare(host, port, timeout)
	if err != nil {
		es := strings.ToLower(err.Error())
		if strings.Contains(es, "khong chon nla") || strings.Contains(es, "negotiation failure") || strings.Contains(es, "khong tra negotiation") || strings.Contains(es, "tls:") {
			return attemptFail, err.Error()
		}
		return attemptNetErr, err.Error()
	}
	defer conn.Close()
	defer tc.Close()

	br := bufio.NewReader(tc)

	// 1) TSRequest: SPNEGO NegTokenInit -> NTLM NEGOTIATE
	if _, err := tc.Write(tsRequestEncode(spnegoNegTokenInit(ntlmType1Message()), nil)); err != nil {
		return attemptNetErr, "rdp send1: " + err.Error()
	}
	resp1, err := rdpReadTS(br)
	if err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			return attemptNetErr, "rdp: timeout buoc 1"
		}
		return attemptFail, "rdp: " + err.Error()
	}
	if resp1.hasErr && resp1.errCode != 0 {
		return attemptFail, "rdp: " + ntStatusName(resp1.errCode)
	}
	idx := bytes.Index(resp1.negoToken, []byte("NTLMSSP\x00"))
	if idx < 0 {
		return attemptFail, "rdp: khong thay NTLM challenge"
	}
	chal, err := ntlmParseType2(resp1.negoToken[idx:])
	if err != nil {
		return attemptFail, "rdp: " + err.Error()
	}

	// 2) AUTHENTICATE + pubKeyAuth
	auth, exported, flags, err := ntlmBuildType3(chal, uname, domain, pass)
	if err != nil {
		return attemptFail, "rdp ntlm: " + err.Error()
	}

	// Lay SubjectPublicKey tu cert server (BIT STRING content).
	state := tc.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return attemptFail, "rdp: server khong co cert"
	}
	pubKey, err := spkiPublicKeyRaw(state.PeerCertificates[0].RawSubjectPublicKeyInfo)
	if err != nil {
		return attemptFail, "rdp cert: " + err.Error()
	}

	signKey, sealKey := ntlmSealKeys(flags, exported)
	stream, err := rc4.NewCipher(sealKey)
	if err != nil {
		return attemptFail, "rdp rc4: " + err.Error()
	}
	pubKeyAuth := ntlmSealMessage(flags, signKey, sealKey, 0, pubKey, stream)

	if _, err := tc.Write(tsRequestEncode(spnegoNegTokenResp(auth), pubKeyAuth)); err != nil {
		return attemptFail, "rdp: gui type3 that bai (bi tu choi?)"
	}
	resp2, err := rdpReadTS(br)
	if err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			return attemptNetErr, "rdp: timeout buoc 2"
		}
		// Windows dong ket noi / TLS alert khi sai credential
		return attemptFail, "rdp: " + err.Error()
	}
	if resp2.hasErr && resp2.errCode != 0 {
		return attemptFail, "rdp: " + ntStatusName(resp2.errCode)
	}
	if len(resp2.pubKeyAuth) > 0 || (resp2.hasErr && resp2.errCode == 0) {
		return attemptSuccess, "rdp NLA login ok"
	}
	return attemptFail, "rdp: phan hoi khong ro"
}

// spkiPublicKeyRaw lay raw DER cua SubjectPublicKey (BIT STRING content).
func spkiPublicKeyRaw(spki []byte) ([]byte, error) {
	tag, val, _, err := berNext(spki)
	if err != nil || tag != 0x30 {
		return nil, fmt.Errorf("spki khong hop le")
	}
	b := val
	if _, _, rest, err := berNext(b); err != nil { // algorithm
		return nil, err
	} else {
		b = rest
	}
	tag, val, _, err = berNext(b)
	if err != nil || tag != 0x03 || len(val) < 2 {
		return nil, fmt.Errorf("spki thieu BIT STRING")
	}
	return val[1:], nil // bo unused-bits byte
}

// rdpProbe: doc negotiation + cert de fingerprint trong scan stage.
func rdpProbe(host string, port int, timeout time.Duration) (banner string, info *TLSInfo) {
	conn, err := dialTimeout(host, port, timeout)
	if err != nil {
		return "", nil
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout + 2*time.Second))
	nt, val, has, err := rdpNegotiate(conn)
	if err != nil {
		return "", nil
	}
	if !has {
		return "rdp (legacy)", nil
	}
	if nt == rdpNegTypeFail {
		return fmt.Sprintf("rdp neg-fail-%d", val), nil
	}
	proto := val
	switch {
	case proto&2 != 0:
		banner = "rdp nla"
	case proto&1 != 0:
		banner = "rdp tls"
	default:
		banner = "rdp standard"
	}
	if proto&1 != 0 {
		tc := tls.Client(conn, &tls.Config{InsecureSkipVerify: true, ServerName: host, MinVersion: tls.VersionTLS10})
		if err := tc.Handshake(); err == nil {
			state := tc.ConnectionState()
			if len(state.PeerCertificates) > 0 {
				c := state.PeerCertificates[0]
				info = &TLSInfo{
					Subject:   c.Subject.String(),
					Issuer:    c.Issuer.String(),
					CN:        c.Subject.CommonName,
					Org:       strings.Join(c.Subject.Organization, ", "),
					NotBefore: c.NotBefore.Format("2006-01-02"),
					NotAfter:  c.NotAfter.Format("2006-01-02"),
				}
			}
			tc.Close()
		}
	}
	return banner, info
}

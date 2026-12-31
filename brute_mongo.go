package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"hash"
	"io"
	"math"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ---------------- BSON mini codec ----------------

type bsonDoc map[string]any

func appendCString(dst []byte, s string) []byte {
	dst = append(dst, s...)
	return append(dst, 0)
}

func bsonAppendElem(dst []byte, key string, v any) []byte {
	switch x := v.(type) {
	case nil:
		dst = append(dst, 0x0A)
		dst = appendCString(dst, key)
	case bool:
		dst = append(dst, 0x08)
		dst = appendCString(dst, key)
		if x {
			dst = append(dst, 1)
		} else {
			dst = append(dst, 0)
		}
	case string:
		dst = append(dst, 0x02)
		dst = appendCString(dst, key)
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], uint32(len(x)+1))
		dst = append(dst, b[:]...)
		dst = append(dst, x...)
		dst = append(dst, 0)
	case []byte:
		dst = append(dst, 0x05)
		dst = appendCString(dst, key)
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], uint32(len(x)))
		dst = append(dst, b[:]...)
		dst = append(dst, 0x00)
		dst = append(dst, x...)
	case int:
		dst = append(dst, 0x10)
		dst = appendCString(dst, key)
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], uint32(int32(x)))
		dst = append(dst, b[:]...)
	case int32:
		dst = append(dst, 0x10)
		dst = appendCString(dst, key)
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], uint32(x))
		dst = append(dst, b[:]...)
	case int64:
		dst = append(dst, 0x12)
		dst = appendCString(dst, key)
		var b [8]byte
		binary.LittleEndian.PutUint64(b[:], uint64(x))
		dst = append(dst, b[:]...)
	case float64:
		dst = append(dst, 0x01)
		dst = appendCString(dst, key)
		var b [8]byte
		binary.LittleEndian.PutUint64(b[:], math.Float64bits(x))
		dst = append(dst, b[:]...)
	case bsonDoc:
		dst = append(dst, 0x03)
		dst = appendCString(dst, key)
		dst = append(dst, bsonEncode(x)...)
	case []any:
		dst = append(dst, 0x04)
		dst = appendCString(dst, key)
		arr := bsonDoc{}
		for i, e := range x {
			arr[strconv.Itoa(i)] = e
		}
		dst = append(dst, bsonEncode(arr)...)
	default:
		return bsonAppendElem(dst, key, fmt.Sprint(x))
	}
	return dst
}

func bsonEncode(doc bsonDoc) []byte {
	keys := make([]string, 0, len(doc))
	for k := range doc {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	body := make([]byte, 0, 128)
	for _, k := range keys {
		body = bsonAppendElem(body, k, doc[k])
	}
	out := make([]byte, 4, 5+len(body))
	binary.LittleEndian.PutUint32(out[:4], uint32(5+len(body)))
	out = append(out, body...)
	return append(out, 0)
}

func bsonDecodeValue(t byte, b []byte) (any, int, error) {
	switch t {
	case 0x01:
		if len(b) < 8 {
			return nil, 0, fmt.Errorf("bson short")
		}
		return math.Float64frombits(binary.LittleEndian.Uint64(b[:8])), 8, nil
	case 0x02, 0x0D, 0x0E:
		if len(b) < 4 {
			return nil, 0, fmt.Errorf("bson short")
		}
		l := int(int32(binary.LittleEndian.Uint32(b[:4])))
		if l < 0 || 4+l > len(b) {
			return nil, 0, fmt.Errorf("bson string")
		}
		s := ""
		if l > 0 {
			s = string(b[4 : 4+l-1])
		}
		return s, 4 + l, nil
	case 0x03:
		if len(b) < 4 {
			return nil, 0, fmt.Errorf("bson short")
		}
		l := int(int32(binary.LittleEndian.Uint32(b[:4])))
		if l < 5 || l > len(b) {
			return nil, 0, fmt.Errorf("bson doc")
		}
		d, err := bsonDecode(b[:l])
		return d, l, err
	case 0x04:
		if len(b) < 4 {
			return nil, 0, fmt.Errorf("bson short")
		}
		l := int(int32(binary.LittleEndian.Uint32(b[:4])))
		if l < 5 || l > len(b) {
			return nil, 0, fmt.Errorf("bson array")
		}
		d, err := bsonDecode(b[:l])
		if err != nil {
			return nil, 0, err
		}
		arr := make([]any, 0, len(d))
		for i := 0; i < len(d); i++ {
			arr = append(arr, d[strconv.Itoa(i)])
		}
		return arr, l, nil
	case 0x05:
		if len(b) < 5 {
			return nil, 0, fmt.Errorf("bson short")
		}
		l := int(int32(binary.LittleEndian.Uint32(b[:4])))
		if l < 0 || 5+l > len(b) {
			return nil, 0, fmt.Errorf("bson binary")
		}
		return append([]byte(nil), b[5:5+l]...), 5 + l, nil
	case 0x06, 0x0A:
		return nil, 0, nil
	case 0x07:
		if len(b) < 12 {
			return nil, 0, fmt.Errorf("bson short")
		}
		return append([]byte(nil), b[:12]...), 12, nil
	case 0x08:
		if len(b) < 1 {
			return nil, 0, fmt.Errorf("bson short")
		}
		return b[0] != 0, 1, nil
	case 0x09, 0x11, 0x12:
		if len(b) < 8 {
			return nil, 0, fmt.Errorf("bson short")
		}
		if t == 0x12 {
			return int64(binary.LittleEndian.Uint64(b[:8])), 8, nil
		}
		return append([]byte(nil), b[:8]...), 8, nil
	case 0x0B:
		end := 1
		for end < len(b) && b[end-1] != 0 {
			end++
		}
		_ = end
		// regex: two cstrings
		i := 0
		for n := 0; n < 2; n++ {
			for i < len(b) && b[i] != 0 {
				i++
			}
			if i >= len(b) {
				return nil, 0, fmt.Errorf("bson regex")
			}
			i++
		}
		return nil, i, nil
	case 0x10:
		if len(b) < 4 {
			return nil, 0, fmt.Errorf("bson short")
		}
		return int32(binary.LittleEndian.Uint32(b[:4])), 4, nil
	case 0x13:
		if len(b) < 16 {
			return nil, 0, fmt.Errorf("bson short")
		}
		return append([]byte(nil), b[:16]...), 16, nil
	default:
		return nil, 0, fmt.Errorf("bson type 0x%02x", t)
	}
}

func bsonDecode(b []byte) (bsonDoc, error) {
	if len(b) < 5 {
		return nil, fmt.Errorf("bson short")
	}
	total := int(int32(binary.LittleEndian.Uint32(b[:4])))
	if total < 5 {
		return nil, fmt.Errorf("bson size")
	}
	if total > len(b) {
		total = len(b)
	}
	doc := bsonDoc{}
	i := 4
	for i < total {
		t := b[i]
		i++
		if t == 0 {
			break
		}
		k := i
		for i < total && b[i] != 0 {
			i++
		}
		if i >= total {
			return doc, nil
		}
		key := string(b[k:i])
		i++
		val, n, err := bsonDecodeValue(t, b[i:total])
		if err != nil {
			return doc, err
		}
		i += n
		doc[key] = val
	}
	return doc, nil
}

func bsonNum(v any) float64 {
	switch x := v.(type) {
	case int32:
		return float64(x)
	case int64:
		return float64(x)
	case int:
		return float64(x)
	case float64:
		return x
	}
	return 0
}

func bsonStr(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func bsonBool(v any) bool {
	b, _ := v.(bool)
	return b
}

// ---------------- MongoDB OP_MSG ----------------

type mongoWire struct {
	conn  net.Conn
	reqID int32
}

func (m *mongoWire) cmd(doc bsonDoc) (bsonDoc, error) {
	m.reqID++
	body := bsonEncode(doc)
	msg := make([]byte, 16+4+1+len(body))
	binary.LittleEndian.PutUint32(msg[0:4], uint32(len(msg)))
	binary.LittleEndian.PutUint32(msg[4:8], uint32(m.reqID))
	binary.LittleEndian.PutUint32(msg[8:12], 0)
	binary.LittleEndian.PutUint32(msg[12:16], 2013) // OP_MSG
	// flags 0 (bytes 16..20), section kind 0 (byte 20), body at 21
	msg[20] = 0
	copy(msg[21:], body)
	if _, err := m.conn.Write(msg); err != nil {
		return nil, err
	}
	var h [16]byte
	if _, err := io.ReadFull(m.conn, h[:]); err != nil {
		return nil, err
	}
	l := int(int32(binary.LittleEndian.Uint32(h[0:4])))
	if l < 21 || l > 1<<24 {
		return nil, fmt.Errorf("mongo: message length %d", l)
	}
	buf := make([]byte, l-16)
	if _, err := io.ReadFull(m.conn, buf); err != nil {
		return nil, err
	}
	idx := 4 // skip flagBits
	for idx < len(buf) {
		kind := buf[idx]
		idx++
		if kind == 0 {
			return bsonDecode(buf[idx:])
		}
		if kind == 1 { // document sequence
			if idx+4 > len(buf) {
				break
			}
			sz := int(int32(binary.LittleEndian.Uint32(buf[idx : idx+4])))
			if sz < 4 || idx+sz > len(buf) {
				break
			}
			idx += sz
			continue
		}
		break
	}
	return nil, fmt.Errorf("mongo: khong co body")
}

func mongoOpen(host string, port int, timeout time.Duration) (*mongoWire, error) {
	conn, err := dialTimeout(host, port, timeout)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(timeout + 8*time.Second))
	return &mongoWire{conn: conn}, nil
}

// mongoNoAuth: listDatabases khong can credential?
func mongoNoAuth(host string, port int, timeout time.Duration) (bool, string, error) {
	mw, err := mongoOpen(host, port, timeout)
	if err != nil {
		return false, "", err
	}
	defer mw.conn.Close()
	resp, err := mw.cmd(bsonDoc{"listDatabases": int32(1), "$db": "admin"})
	if err != nil {
		return false, "", err
	}
	if bsonNum(resp["ok"]) != 1 {
		return false, bsonStr(resp["errmsg"]), nil
	}
	dbs := 0
	if arr, ok := resp["databases"].([]any); ok {
		dbs = len(arr)
	}
	return true, fmt.Sprintf("mongodb khong can auth (%d db)", dbs), nil
}

func pbkdf2Generic(newHash func() hash.Hash, password, salt []byte, iter, keyLen int) []byte {
	hLen := newHash().Size()
	nBlocks := (keyLen + hLen - 1) / hLen
	dk := make([]byte, 0, nBlocks*hLen)
	for block := 1; block <= nBlocks; block++ {
		mac := hmac.New(newHash, password)
		mac.Write(salt)
		var ib [4]byte
		binary.BigEndian.PutUint32(ib[:], uint32(block))
		mac.Write(ib[:])
		u := mac.Sum(nil)
		t := append([]byte(nil), u...)
		for i := 1; i < iter; i++ {
			mac.Reset()
			mac.Write(u)
			u = mac.Sum(nil)
			for j := range t {
				t[j] ^= u[j]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:keyLen]
}

func scramEscape(s string) string {
	s = strings.ReplaceAll(s, "=", "=3D")
	s = strings.ReplaceAll(s, ",", "=2C")
	return s
}

func parseScramAttrs(s string) map[string]string {
	out := map[string]string{}
	for _, part := range strings.Split(s, ",") {
		if i := strings.IndexByte(part, '='); i > 0 {
			out[part[:i]] = part[i+1:]
		}
	}
	return out
}

func scramNonce() string {
	b := make([]byte, 18)
	_, _ = rand.Read(b)
	return base64.RawStdEncoding.EncodeToString(b)
}

// mongoScram tra ve status, detail, fallback (fallback=true: mechanism khong ho tro).
func mongoScram(mw *mongoWire, mech, user, pass string) (attemptStatus, string, bool) {
	var newHash func() hash.Hash
	keyLen := 32
	if mech == "SCRAM-SHA-1" {
		newHash = sha1.New
		keyLen = 20
	} else {
		newHash = sha256.New
	}

	nonce := scramNonce()
	clientFirstBare := "n=" + scramEscape(user) + ",r=" + nonce
	clientFirst := "n,," + clientFirstBare

	resp, err := mw.cmd(bsonDoc{
		"saslStart":     int32(1),
		"mechanism":     mech,
		"payload":       []byte(clientFirst),
		"autoAuthorize": int32(1),
		"$db":           "admin",
	})
	if err != nil {
		return attemptNetErr, err.Error(), false
	}
	if bsonNum(resp["ok"]) != 1 {
		low := strings.ToLower(bsonStr(resp["errmsg"]) + " " + bsonStr(resp["codeName"]))
		if strings.Contains(low, "mechanism") || strings.Contains(low, "unsupported") || strings.Contains(low, "no such") {
			return attemptFail, bsonStr(resp["errmsg"]), true
		}
		return attemptFail, bsonStr(resp["errmsg"]), false
	}
	cid := bsonNum(resp["conversationId"])
	payload, _ := resp["payload"].([]byte)
	serverFirst := string(payload)
	attrs := parseScramAttrs(serverFirst)
	rnonce := attrs["r"]
	saltB64 := attrs["s"]
	iter, _ := strconv.Atoi(attrs["i"])
	if !strings.HasPrefix(rnonce, nonce) || saltB64 == "" || iter <= 0 || iter > 1000000 {
		return attemptFail, "SCRAM server-first khong hop le", false
	}
	salt, err := base64.StdEncoding.DecodeString(saltB64)
	if err != nil {
		return attemptFail, "SCRAM salt khong hop le", false
	}

	salted := pbkdf2Generic(newHash, []byte(pass), salt, iter, keyLen)
	clientKey := hmacSum(newHash, salted, []byte("Client Key"))
	storedKeyHash := newHash()
	storedKeyHash.Write(clientKey)
	storedKey := storedKeyHash.Sum(nil)
	clientFinalWithoutProof := "c=biws,r=" + rnonce
	authMsg := clientFirstBare + "," + serverFirst + "," + clientFinalWithoutProof
	clientSig := hmacSum(newHash, storedKey, []byte(authMsg))
	proof := make([]byte, len(clientKey))
	for i := range clientKey {
		proof[i] = clientKey[i] ^ clientSig[i]
	}
	clientFinal := clientFinalWithoutProof + ",p=" + base64.StdEncoding.EncodeToString(proof)

	resp, err = mw.cmd(bsonDoc{
		"saslContinue":   int32(1),
		"conversationId": cid,
		"payload":        []byte(clientFinal),
		"$db":            "admin",
	})
	if err != nil {
		return attemptNetErr, err.Error(), false
	}
	if bsonNum(resp["ok"]) != 1 {
		return attemptFail, bsonStr(resp["errmsg"]), false
	}
	payload, _ = resp["payload"].([]byte)
	sattrs := parseScramAttrs(string(payload))
	if v, ok := sattrs["v"]; ok {
		serverKey := hmacSum(newHash, salted, []byte("Server Key"))
		serverSig := hmacSum(newHash, serverKey, []byte(authMsg))
		if !hmac.Equal([]byte(v), []byte(base64.StdEncoding.EncodeToString(serverSig))) {
			return attemptFail, "SCRAM server signature khong khop", false
		}
	}
	if bsonBool(resp["done"]) {
		return attemptSuccess, "mongodb " + mech + " ok", false
	}
	// gui tiep conversation rong de ket thuc
	resp, err = mw.cmd(bsonDoc{
		"saslContinue":   int32(1),
		"conversationId": cid,
		"payload":        []byte{},
		"$db":            "admin",
	})
	if err != nil {
		return attemptNetErr, err.Error(), false
	}
	if bsonNum(resp["ok"]) != 1 {
		return attemptFail, bsonStr(resp["errmsg"]), false
	}
	return attemptSuccess, "mongodb " + mech + " ok", false
}

func hmacSum(newHash func() hash.Hash, key, data []byte) []byte {
	mac := hmac.New(newHash, key)
	mac.Write(data)
	return mac.Sum(nil)
}

func mongoAttempt(host string, port int, user, pass string, timeout time.Duration) (attemptStatus, string) {
	if user == "" {
		return attemptFail, ""
	}
	mw, err := mongoOpen(host, port, timeout)
	if err != nil {
		return attemptNetErr, err.Error()
	}
	defer mw.conn.Close()

	st, detail, fallback := mongoScram(mw, "SCRAM-SHA-256", user, pass)
	if fallback {
		_ = mw.conn.Close()
		mw, err = mongoOpen(host, port, timeout)
		if err != nil {
			return attemptNetErr, err.Error()
		}
		defer mw.conn.Close()
		st, detail, _ = mongoScram(mw, "SCRAM-SHA-1", user, pass)
	}
	return st, detail
}

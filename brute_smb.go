package main

import (
	"errors"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/hirochachacha/go-smb2"
)

func smbAttempt(host string, port int, user, pass string, timeout time.Duration) (attemptStatus, string) {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	nc, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return attemptNetErr, err.Error()
	}
	defer nc.Close()
	_ = nc.SetDeadline(time.Now().Add(timeout + 10*time.Second))

	d := &smb2.Dialer{
		Initiator: &smb2.NTLMInitiator{User: user, Password: pass},
	}
	s, err := d.Dial(nc)
	if err != nil {
		es := strings.ToLower(err.Error())
		var ne net.Error
		if errors.As(err, &ne) ||
			strings.Contains(es, "eof") ||
			strings.Contains(es, "reset") ||
			strings.Contains(es, "broken pipe") ||
			strings.Contains(es, "timeout") {
			return attemptNetErr, err.Error()
		}
		return attemptFail, err.Error()
	}
	_ = s.Logoff()
	return attemptSuccess, "smb login ok"
}

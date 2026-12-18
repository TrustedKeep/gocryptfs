package main

import (
	"net"
	"net/http"
	"testing"
	"time"
)

func TestHealthCheckReportsSuspension(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	gate := new(keyGate)
	serveHealthCheck(ln, gate)

	c := &http.Client{Timeout: 5 * time.Second}
	url := "http://" + ln.Addr().String() + "/"
	for _, tc := range []struct {
		suspended bool
		want      int
	}{
		{false, http.StatusOK},
		{true, http.StatusServiceUnavailable},
		{false, http.StatusOK},
	} {
		gate.suspended.Store(tc.suspended)
		resp, err := c.Get(url)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != tc.want {
			t.Errorf("suspended=%v: status = %d, want %d", tc.suspended, resp.StatusCode, tc.want)
		}
	}
}

package panel

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/InazumaV/V2bX/conf"
	"github.com/sirupsen/logrus"
)

type failingTransport func(*http.Request) (*http.Response, error)

func (f failingTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestPanelErrorsKeepCredentialsPrivate(t *testing.T) {
	const key = "canary +&/=?%"
	var logs bytes.Buffer
	logger := logrus.StandardLogger()
	out, level := logger.Out, logger.GetLevel()
	logger.SetOutput(&logs)
	logger.SetLevel(logrus.DebugLevel)
	defer func() { logger.SetOutput(out); logger.SetLevel(level) }()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("token") != key {
			t.Error("panel authentication changed")
		}
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, r.URL.RequestURI(), key)
	}))
	defer srv.Close()
	c, err := New(&conf.ApiConfig{APIHost: srv.URL, Key: key, NodeType: "vmess"})
	if err != nil {
		t.Fatal(err)
	}
	c.Debug()
	check := func(err error, want string) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("missing expected diagnostic %q", want)
		}
		for _, s := range []string{key, url.QueryEscape(key), "token="} {
			if strings.Contains(err.Error()+logs.String(), s) {
				t.Fatal("credential exposed")
			}
		}
	}
	for i := 0; i < 2; i++ {
		_, err = c.GetNodeInfo()
		check(err, "HTTP 403")
	}
	var calls atomic.Int32
	c.client.SetTransport(failingTransport(func(r *http.Request) (*http.Response, error) { calls.Add(1); return nil, context.DeadlineExceeded }))
	c.client.SetRetryWaitTime(time.Millisecond).SetRetryMaxWaitTime(time.Millisecond)
	err = c.ReportUserTraffic(nil)
	check(err, "deadline exceeded")
	if !errors.Is(err, context.DeadlineExceeded) || calls.Load() < 2 {
		t.Fatal("timeout or retry path was not exercised")
	}
}

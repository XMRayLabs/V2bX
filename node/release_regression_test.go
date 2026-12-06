package node

import (
	"encoding/json"
	"errors"
	"github.com/InazumaV/V2bX/api/panel"
	"github.com/InazumaV/V2bX/common/task"
	"github.com/InazumaV/V2bX/conf"
	vcore "github.com/InazumaV/V2bX/core"
	"github.com/InazumaV/V2bX/limiter"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

type releaseCore struct {
	vcore.Core
	old     *panel.NodeInfo
	active  *panel.NodeInfo
	removed int
	reads   int
}

func (f *releaseCore) DelNode(string) error { f.active = nil; return nil }
func (f *releaseCore) AddNode(_ string, n *panel.NodeInfo, _ *conf.Options) error {
	if n != f.old {
		return errors.New("invalid candidate")
	}
	f.active = n
	return nil
}
func (f *releaseCore) AddUsers(p *vcore.AddUsersParams) (int, error) { return len(p.Users), nil }
func (f *releaseCore) DelUsers(u []panel.UserInfo, _ string, _ *panel.NodeInfo) error {
	f.removed += len(u)
	return nil
}
func (f *releaseCore) GetUserTrafficSlice(string, bool) ([]panel.UserTraffic, error) {
	f.reads++
	return []panel.UserTraffic{{UID: 7, Upload: 10, Download: 20}}, nil
}
func releaseController(t *testing.T, h http.HandlerFunc) (*Controller, *releaseCore) {
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	p, e := panel.New(&conf.ApiConfig{APIHost: s.URL, NodeType: "vmess"})
	if e != nil {
		t.Fatal(e)
	}
	old := &panel.NodeInfo{Type: "vmess"}
	f := &releaseCore{old: old, active: old}
	c := NewController(f, p, &conf.Options{Name: "test"})
	c.info = old
	c.tag = "test"
	c.userList = []panel.UserInfo{{Uuid: "a", Id: 7}}
	limiter.Init()
	c.limiter = limiter.AddLimiter(c.tag, &c.LimitConfig, c.userList, nil)
	return c, f
}
func TestReleaseEmptyUsers(t *testing.T) {
	status := 304
	c, f := releaseController(t, func(w http.ResponseWriter, r *http.Request) {
		switch filepath.Base(r.URL.Path) {
		case "config":
			w.WriteHeader(304)
		case "user":
			w.WriteHeader(status)
			if status == 200 {
				w.Write([]byte(`{"users":[]}`))
			}
		default:
			w.Write([]byte(`{"alive":{}}`))
		}
	})
	c.nodeInfoMonitor()
	if f.removed != 0 {
		t.Fatal("304 revoked users")
	}
	status = 200
	c.nodeInfoMonitor()
	if f.removed != 1 || len(c.userList) != 0 {
		t.Fatal("empty list did not revoke last user")
	}
}
func TestReleaseRetryTraffic(t *testing.T) {
	var batches []map[int][]int64
	c, _ := releaseController(t, func(w http.ResponseWriter, r *http.Request) {
		var b map[int][]int64
		json.NewDecoder(r.Body).Decode(&b)
		batches = append(batches, b)
		if len(batches) == 1 {
			w.WriteHeader(503)
		}
	})
	c.reportUserTrafficTask()
	c.reportUserTrafficTask()
	c.reportUserTrafficTask()
	if len(batches) != 3 || batches[1][7][0] != 20 || batches[1][7][1] != 40 || batches[2][7][0] != 10 {
		t.Fatalf("unexpected reports %v", batches)
	}
}
func TestReleaseRollback(t *testing.T) {
	c, f := releaseController(t, func(http.ResponseWriter, *http.Request) {})
	if err := c.reloadNode(&panel.NodeInfo{Type: "new"}, c.userList, nil); err == nil || f.active != f.old || c.offline || c.info != f.old {
		t.Fatal("old node not restored")
	}
}
func TestReleaseLimitsAndOnlineError(t *testing.T) {
	u := panel.UserInfo{Uuid: "a", Id: 7, DeviceLimit: 5}
	v := u
	v.DeviceLimit = 1
	d, a := compareUserList([]panel.UserInfo{u}, []panel.UserInfo{v})
	if len(d) != 1 || len(a) != 1 {
		t.Fatal("device change ignored")
	}
	c, _ := releaseController(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) })
	if err := c.apiClient.ReportNodeOnlineUsers(&map[int][]string{}); err == nil {
		t.Fatal("failed report accepted")
	}
	p := &task.Task{Interval: time.Minute}
	p.SetInterval(3 * time.Minute)
	if p.Interval != 3*time.Minute {
		t.Fatal("interval not updated")
	}
}
func TestReleasePrivateKey(t *testing.T) {
	p := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(p, []byte("previous-long-value"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := writePrivate(p, []byte("key")); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	st, _ := os.Stat(p)
	if string(b) != "key" || runtime.GOOS != "windows" && st.Mode().Perm() != 0600 {
		t.Fatal("private file not replaced securely")
	}
}

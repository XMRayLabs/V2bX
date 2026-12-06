package xray

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"github.com/InazumaV/V2bX/limiter"
	quic "github.com/apernet/quic-go"
	"github.com/apernet/quic-go/quicvarint"
	xc "github.com/xtls/xray-core/infra/conf"
	hy "github.com/xtls/xray-core/proxy/hysteria"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/InazumaV/V2bX/api/panel"
	"github.com/InazumaV/V2bX/conf"
	vcore "github.com/InazumaV/V2bX/core"
	"github.com/apernet/quic-go/http3"
)

func TestHysteria2PanelAuthentication(t *testing.T) {
	fixture := httptest.NewTLSServer(nil)
	cert := fixture.TLS.Certificates[0]
	fixture.Close()
	dir := t.TempDir()
	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	certPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	for path, block := range map[string]*pem.Block{certPath: {Type: "CERTIFICATE", Bytes: cert.Certificate[0]}, keyPath: {Type: "PRIVATE KEY", Bytes: key}} {
		if err := os.WriteFile(path, pem.EncodeToMemory(block), 0600); err != nil {
			t.Fatal(err)
		}
	}
	listener, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.LocalAddr().(*net.UDPAddr)
	listener.Close()
	t.Setenv("XRAY_LOCATION_ASSET", dir)
	t.Setenv("XRAY_DNS_PATH", "")
	c, err := New(&conf.CoreConfig{XrayConfig: conf.NewXrayConfig()})
	if err != nil {
		t.Fatal(err)
	}
	if err = c.Start(); err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	h := &panel.Hysteria2Node{CommonNode: panel.CommonNode{ServerPort: addr.Port}, Ignore_Client_Bandwidth: true}
	info := &panel.NodeInfo{Type: "hysteria2", Security: panel.Tls, Hysteria2: h, Common: &h.CommonNode}
	opts := &conf.Options{ListenIP: "127.0.0.1", XrayOptions: conf.NewXrayOptions(), CertConfig: &conf.CertConfig{CertMode: "file", CertFile: certPath, KeyFile: keyPath}}
	if err = c.AddNode("hy2", info, opts); err != nil {
		t.Fatal(err)
	}
	// The new freedom outbound denies loopback by default. Allow it only in this test.
	x := c.(*Xray)
	if err = x.removeOutbound("hy2"); err != nil {
		t.Fatal(err)
	}
	raw := json.RawMessage(`{"finalRules":[{"action":"allow","ip":["127.0.0.1/32","::1/128"]}]}`)
	out, err := (&xc.OutboundDetourConfig{Protocol: "freedom", Tag: "hy2", Settings: &raw}).Build()
	if err != nil {
		t.Fatal(err)
	}
	if err = x.addOutbound(out); err != nil {
		t.Fatal(err)
	}
	users := []panel.UserInfo{{Id: 1, Uuid: "ad07497e-a06d-4c7a-826c-1ef86e10c16d"}}
	if n, err := c.AddUsers(&vcore.AddUsersParams{Tag: "hy2", Users: users, NodeInfo: info}); err != nil || n != 1 {
		t.Fatalf("add users: %d, %v", n, err)
	}
	limiter.Init()
	limiter.AddLimiter("hy2", &conf.LimitConfig{}, users, nil)
	defer limiter.DeleteLimiter("hy2")
	roots := x509.NewCertPool()
	roots.AddCert(fixture.Certificate())
	check := func(want bool) {
		t.Helper()
		deadline := time.Now().Add(4 * time.Second)
		for {
			tr := &http3.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}
			connections := make(chan *quic.Conn, 1)
			tr.Dial = func(ctx context.Context, a string, cfg *tls.Config, qc *quic.Config) (*quic.Conn, error) {
				conn, err := quic.DialAddr(ctx, a, cfg, qc)
				if err == nil {
					connections <- conn
				}
				return conn, err
			}
			client := &http.Client{Transport: tr, Timeout: 2 * time.Second}
			req, err := http.NewRequest("POST", "https://"+addr.String()+"/auth", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Host = "hysteria"
			req.Header.Set("Hysteria-Auth", users[0].Uuid)
			resp, err := client.Do(req)
			if err != nil {
				tr.Close()
				t.Fatal(err)
			}
			resp.Body.Close()
			if want && resp.StatusCode == 233 {
				endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "verified-hy2-response") }))
				defer endpoint.Close()
				stream, err := (<-connections).OpenStream()
				if err != nil {
					t.Fatal(err)
				}
				stream.SetDeadline(time.Now().Add(4 * time.Second))
				if _, err = stream.Write(quicvarint.Append(nil, 0x401)); err != nil {
					t.Fatal(err)
				}
				if err = hy.WriteTCPRequest(stream, endpoint.Listener.Addr().String()); err != nil {
					t.Fatal(err)
				}
				if _, err = io.WriteString(stream, "GET / HTTP/1.0\r\nHost: localhost\r\n\r\n"); err != nil {
					t.Fatal(err)
				}
				if ok, msg, err := hy.ReadTCPResponse(stream); err != nil || !ok {
					t.Fatalf("tunnel: %v %s", err, msg)
				}
				body, err := io.ReadAll(stream)
				if err != nil || !strings.Contains(string(body), "verified-hy2-response") {
					t.Fatalf("forward: %q %v", body, err)
				}
				stats, err := c.GetUserTrafficSlice("hy2", false)
				if err != nil || len(stats) != 1 || stats[0].UID != users[0].Id || stats[0].Upload == 0 || stats[0].Download == 0 {
					t.Fatalf("accounting: %+v %v", stats, err)
				}
			}
			tr.Close()
			if (resp.StatusCode == 233) == want {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("authentication status %d, want success=%v", resp.StatusCode, want)
			}
			time.Sleep(30 * time.Millisecond)
		}
	}
	check(true)
	if err = c.DelUsers(users, "hy2", info); err != nil {
		t.Fatal(err)
	}
	check(false)
}

func TestMigratedProtocolInbounds(t *testing.T) {
	opts := &conf.Options{ListenIP: "127.0.0.1", XrayOptions: conf.NewXrayOptions()}
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, typ := range []string{"vmess", "vless", "trojan", "shadowsocks"} {
		t.Run(typ, func(t *testing.T) {
			info := &panel.NodeInfo{Type: typ, Common: &panel.CommonNode{ServerPort: 1443}, VAllss: &panel.VAllssNode{Network: "tcp"}, Trojan: &panel.TrojanNode{Network: "tcp", NetworkSettings: json.RawMessage("{}")}, Shadowsocks: &panel.ShadowsocksNode{Cipher: "aes-128-gcm"}}
			if typ == "vless" {
				info.Security = panel.Reality
				info.VAllss.TlsSettings = panel.TlsSettings{ServerName: "example.com", ServerPort: "443", ShortId: "abcd", PrivateKey: base64.RawURLEncoding.EncodeToString(key.Bytes())}
			}
			if _, err := buildInbound(opts, info, "test"); err != nil {
				t.Fatal(err)
			}
		})
	}
}

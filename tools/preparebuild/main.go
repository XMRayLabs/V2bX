// Command preparebuild prepares the pinned sing-box for the shared REALITY API.
// Use the emitted alternate modfile for builds that include sing-box with uTLS.
package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func run() error {
	if len(os.Args) != 2 {
		return fmt.Errorf("usage: preparebuild <output-directory>")
	}
	out, err := filepath.Abs(os.Args[1])
	if err != nil {
		return err
	}
	if err = os.MkdirAll(out, 0755); err != nil {
		return err
	}
	cmd := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", "github.com/sagernet/sing-box")
	cmd.Stderr = os.Stderr
	dir, err := cmd.Output()
	if err != nil {
		return err
	}
	src := filepath.Join(strings.TrimSpace(string(dir)), "common", "tls", "reality_server.go")
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	b = bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n"))
	for _, edit := range [][2]string{{"\x22crypto/tls\x22", "\x22crypto/ecdh\x22\n\t\x22crypto/tls\x22"}, {"tlsConfig.PrivateKey = privateKey", "tlsConfig.PrivateKey, err = ecdh.X25519().NewPrivateKey(privateKey)\n\tif err != nil { return nil, E.Cause(err, \x22invalid reality private key\x22) }"}} {
		if bytes.Count(b, []byte(edit[0])) != 1 {
			return fmt.Errorf("unexpected sing-box source in %s", src)
		}
		b = bytes.Replace(b, []byte(edit[0]), []byte(edit[1]), 1)
	}
	staged := filepath.Join(out, "sing-box-8d054dcd-compat1")
	if _, e := os.Stat(filepath.Join(staged, ".prepared")); os.IsNotExist(e) {
		tmp, e := os.MkdirTemp(out, "prepare-")
		if e != nil {
			return e
		}
		defer os.RemoveAll(tmp)
		if err = os.CopyFS(tmp, os.DirFS(strings.TrimSpace(string(dir)))); err != nil {
			return err
		}
		dst := filepath.Join(tmp, "common", "tls", "reality_server.go")
		if err = os.Chmod(dst, 0644); err != nil {
			return err
		}
		if err = os.WriteFile(dst, b, 0644); err != nil {
			return err
		}
		if err = os.WriteFile(filepath.Join(tmp, ".prepared"), nil, 0644); err != nil {
			return err
		}
		if err = os.Rename(tmp, staged); err != nil {
			return err
		}
	} else if e != nil {
		return e
	}
	for _, ext := range []string{"mod", "sum"} {
		body, e := os.ReadFile("go." + ext)
		if e != nil {
			return e
		}
		if e = os.WriteFile(filepath.Join(out, "go."+ext), body, 0644); e != nil {
			return e
		}
	}
	edit := exec.Command("go", "mod", "edit", "-modfile="+filepath.Join(out, "go.mod"), "-dropreplace=github.com/sagernet/sing-box@v1.13.0", "-replace=github.com/sagernet/sing-box="+staged)
	edit.Stderr = os.Stderr
	return edit.Run()
}

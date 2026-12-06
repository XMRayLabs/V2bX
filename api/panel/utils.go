package panel

import (
	"context"
	"errors"
	"fmt"
	"net"

	"github.com/go-resty/resty/v2"
	"github.com/sirupsen/logrus"
)

// Raw Resty messages can include query credentials and echoed response bodies.
// Report only structured request metadata at the panel boundary.
type privateHTTPLogger struct{}

func (privateHTTPLogger) Errorf(string, ...interface{}) {}
func (privateHTTPLogger) Warnf(string, ...interface{})  {}
func (privateHTTPLogger) Debugf(string, ...interface{}) {}

func (c *Client) Debug() {
	c.client.OnBeforeRequest(func(_ *resty.Client, req *resty.Request) error {
		logrus.WithField("node_id", c.NodeId).Debugf("panel request: %s", req.Method)
		return nil
	})
}

func (c *Client) checkResponse(res *resty.Response, path string, err error) error {
	// path is the constant API endpoint, never a URL from a request or response.
	if err != nil {
		var n net.Error
		switch {
		case errors.Is(err, context.Canceled):
			return fmt.Errorf("panel request %s: %w", path, context.Canceled)
		case errors.Is(err, context.DeadlineExceeded) || errors.As(err, &n) && n.Timeout():
			return fmt.Errorf("panel request %s: %w", path, context.DeadlineExceeded)
		default:
			return fmt.Errorf("panel request %s: transport failure", path)
		}
	}
	if res == nil || res.RawResponse == nil {
		return fmt.Errorf("panel request %s: no response", path)
	}
	if status := res.StatusCode(); status >= 400 {
		return fmt.Errorf("panel request %s: HTTP %d", path, status)
	}
	return nil
}

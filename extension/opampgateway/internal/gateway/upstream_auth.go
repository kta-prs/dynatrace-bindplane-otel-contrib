// Copyright Dynatrace LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package gateway

import (
	"context"
	"fmt"
	"net/http"

	"github.com/gorilla/websocket"
)

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func (c *upstreamConnection) dialAuthenticated(ctx context.Context, id string) (*websocket.Conn, *http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.settings.endpoint, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("create upstream authentication request: %w", err)
	}
	switch req.URL.Scheme {
	case "ws":
		req.URL.Scheme = "http"
	case "wss":
		req.URL.Scheme = "https"
	default:
		return nil, nil, fmt.Errorf("unsupported upstream scheme %q", req.URL.Scheme)
	}
	req.Header = c.header(id)

	var conn *websocket.Conn
	base := roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		u := *r.URL
		switch u.Scheme {
		case "http":
			u.Scheme = "ws"
		case "https":
			u.Scheme = "wss"
		default:
			return nil, fmt.Errorf("unsupported authenticated upstream scheme %q", u.Scheme)
		}
		if conn != nil {
			_ = conn.Close()
			conn = nil
		}
		var resp *http.Response
		var dialErr error
		conn, resp, dialErr = c.dialer.DialContext(r.Context(), u.String(), r.Header)
		if dialErr != nil && (resp == nil || resp.StatusCode == http.StatusSwitchingProtocols) {
			return resp, dialErr
		}
		return resp, nil
	})
	transport, err := c.settings.authenticator.RoundTripper(base)
	if err != nil {
		return nil, nil, fmt.Errorf("create upstream authentication transport: %w", err)
	}
	if transport == nil {
		return nil, nil, fmt.Errorf("upstream authenticator returned a nil transport")
	}
	resp, err := transport.RoundTrip(req)
	if err != nil {
		if conn != nil {
			_ = conn.Close()
		}
		return nil, resp, fmt.Errorf("authenticate upstream connection: %w", err)
	}
	if conn == nil || resp == nil || resp.StatusCode != http.StatusSwitchingProtocols {
		if conn != nil {
			_ = conn.Close()
		}
		if resp != nil {
			return nil, resp, fmt.Errorf("upstream WebSocket handshake failed: %s", resp.Status)
		}
		return nil, nil, fmt.Errorf("upstream authenticator returned no WebSocket connection")
	}
	return conn, resp, nil
}

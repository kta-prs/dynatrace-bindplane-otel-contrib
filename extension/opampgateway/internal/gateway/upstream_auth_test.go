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
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/extension/extensionauth"
	"go.uber.org/zap"
)

func TestAuthenticatedUpstreamHandshakes(t *testing.T) {
	headers := make(chan http.Header, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		headers <- r.Header.Clone()
		conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err == nil {
			_ = conn.Close()
		}
	}))
	defer server.Close()

	var calls atomic.Int32
	auth := extensionauth.ClientRoundTripperFunc(func(base http.RoundTripper) (http.RoundTripper, error) {
		return roundTripperFunc(func(r *http.Request) (*http.Response, error) {
			r = r.Clone(r.Context())
			r.Header.Set("Authorization", fmt.Sprintf("Bearer token-%d", calls.Add(1)))
			return base.RoundTrip(r)
		}), nil
	})
	c := newUpstreamConnection(*websocket.DefaultDialer, nil, upstreamConnectionSettings{
		endpoint:      "ws" + strings.TrimPrefix(server.URL, "http"),
		headers:       http.Header{"X-Other": []string{"preserved"}},
		userAgent:     "gateway-test",
		agentID:       "agent",
		authenticator: auth,
	}, "test", zap.NewNop())

	for i := 1; i <= 2; i++ {
		conn, err := c.tryConnectOnce(context.Background(), "test")
		require.NoError(t, err)
		require.NoError(t, conn.Close())
		h := <-headers
		require.Equal(t, fmt.Sprintf("Bearer token-%d", i), h.Get("Authorization"))
		require.Equal(t, "preserved", h.Get("X-Other"))
		require.Equal(t, "agent/test", h.Get("X-Opamp-Gateway-Connection-Id"))
		require.Equal(t, "gateway-test", h.Get("User-Agent"))
	}
}

func TestAuthenticatedUpstreamErrors(t *testing.T) {
	for _, tc := range []struct {
		name string
		auth extensionauth.HTTPClient
		want string
	}{
		{"transport setup", extensionauth.ClientRoundTripperFunc(func(http.RoundTripper) (http.RoundTripper, error) {
			return nil, errors.New("setup failed")
		}), "setup failed"},
		{"nil transport", extensionauth.ClientRoundTripperFunc(func(http.RoundTripper) (http.RoundTripper, error) {
			return nil, nil
		}), "nil transport"},
		{"token retrieval", extensionauth.ClientRoundTripperFunc(func(http.RoundTripper) (http.RoundTripper, error) {
			return roundTripperFunc(func(*http.Request) (*http.Response, error) {
				return nil, errors.New("token failed")
			}), nil
		}), "token failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newUpstreamConnection(*websocket.DefaultDialer, nil, upstreamConnectionSettings{
				endpoint: "wss://localhost/opamp", authenticator: tc.auth,
			}, "test", zap.NewNop())
			_, err := c.tryConnectOnce(context.Background(), "test")
			require.ErrorContains(t, err, tc.want)
		})
	}
}

func TestAuthenticatedUpstreamRejected(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer server.Close()
	c := newUpstreamConnection(*websocket.DefaultDialer, nil, upstreamConnectionSettings{
		endpoint:      "ws" + strings.TrimPrefix(server.URL, "http"),
		authenticator: extensionauth.ClientRoundTripperFunc(func(base http.RoundTripper) (http.RoundTripper, error) { return base, nil }),
	}, "test", zap.NewNop())
	_, err := c.tryConnectOnce(context.Background(), "test")
	require.ErrorContains(t, err, "401 Unauthorized")
}

func TestAuthenticatedUpstreamInvalidUpgrade(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, buf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = buf.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: invalid\r\n\r\n")
		_ = buf.Flush()
	}))
	defer server.Close()
	c := newUpstreamConnection(*websocket.DefaultDialer, nil, upstreamConnectionSettings{
		endpoint:      "ws" + strings.TrimPrefix(server.URL, "http"),
		authenticator: extensionauth.ClientRoundTripperFunc(func(base http.RoundTripper) (http.RoundTripper, error) { return base, nil }),
	}, "test", zap.NewNop())
	_, err := c.tryConnectOnce(context.Background(), "test")
	require.ErrorIs(t, err, websocket.ErrBadHandshake)
}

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

package opampgateway

import (
	"context"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/config/confighttp"
	"go.opentelemetry.io/collector/config/confignet"
	"go.opentelemetry.io/collector/config/configtls"
	"go.opentelemetry.io/collector/extension/extensiontest"
)

type testAuthHost struct {
	component.Host
	extensions map[component.ID]component.Component
}

func (h *testAuthHost) GetExtensions() map[component.ID]component.Component {
	return h.extensions
}

type testAuthenticator struct{}

func (*testAuthenticator) Start(context.Context, component.Host) error { return nil }
func (*testAuthenticator) Shutdown(context.Context) error              { return nil }
func (*testAuthenticator) RoundTripper(base http.RoundTripper) (http.RoundTripper, error) {
	return testRoundTripper(func(req *http.Request) (*http.Response, error) {
		req = req.Clone(req.Context())
		req.Header.Set("Authorization", "Bearer test-token")
		return base.RoundTrip(req)
	}), nil
}

type testRoundTripper func(*http.Request) (*http.Response, error)

func (f testRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestUpstreamAuthenticatorStartup(t *testing.T) {
	id := component.NewIDWithName(component.MustNewType("auth_client"), "custom")
	cfg := NewFactory().CreateDefaultConfig().(*Config)
	cfg.Server.Endpoint = "wss://localhost/opamp"
	cfg.Server.Auth = &id
	cfg.Server.TLS.Config.CAFile = filepath.Join(t.TempDir(), "not-created-yet.pem")
	ext, err := NewFactory().Create(context.Background(), extensiontest.NewNopSettings(typ), cfg)
	require.NoError(t, err)
	require.Equal(t, []component.ID{id}, ext.(*OpAMPGateway).Dependencies())
	require.ErrorContains(t, ext.Start(context.Background(), componenttest.NewNopHost()), "authenticator")
	require.NoError(t, ext.Shutdown(context.Background()))

	host := &testAuthHost{Host: componenttest.NewNopHost(), extensions: map[component.ID]component.Component{id: ext}}
	require.ErrorContains(t, ext.Start(context.Background(), host), "authenticator")
	require.NoError(t, ext.Shutdown(context.Background()))

	host.extensions[id] = &testAuthenticator{}
	require.ErrorContains(t, ext.Start(context.Background(), host), "load upstream TLS config")
	require.NoError(t, ext.Shutdown(context.Background()))
}

func TestUpstreamAuthenticatorAndDeferredTLS(t *testing.T) {
	headers := make(chan http.Header, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case headers <- r.Header.Clone():
		default:
		}
		conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err == nil {
			_ = conn.Close()
		}
	}))
	defer server.Close()

	id := component.NewID(component.MustNewType("auth_client"))
	cfg := NewFactory().CreateDefaultConfig().(*Config)
	cfg.Server.Endpoint = "wss" + strings.TrimPrefix(server.URL, "https")
	cfg.Server.Auth = &id
	cfg.Server.TLS.Config.CAFile = filepath.Join(t.TempDir(), "ca.pem")
	cfg.Listener.NetAddr.Endpoint = "127.0.0.1:0"
	ext, err := NewFactory().Create(context.Background(), extensiontest.NewNopSettings(typ), cfg)
	require.NoError(t, err)
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	require.NoError(t, os.WriteFile(cfg.Server.TLS.Config.CAFile, cert, 0o600))
	host := &testAuthHost{
		Host:       componenttest.NewNopHost(),
		extensions: map[component.ID]component.Component{id: &testAuthenticator{}},
	}
	require.NoError(t, ext.Start(context.Background(), host))
	defer func() { require.NoError(t, ext.Shutdown(context.Background())) }()
	select {
	case h := <-headers:
		require.Equal(t, "Bearer test-token", h.Get("Authorization"))
	case <-time.After(5 * time.Second):
		t.Fatal("upstream handshake not received")
	}
}

// TestCreateOpAMPGatewayInvalidUpstreamTLSConfig verifies that an invalid
// server.tls configuration (e.g. a ca_file that cannot be read) fails
// extension creation instead of silently being ignored.
func TestCreateOpAMPGatewayInvalidUpstreamTLSConfig(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{
			Endpoint:    "wss://localhost:4320/v1/opamp",
			Connections: 1,
			TLS: configtls.ClientConfig{
				Config: configtls.Config{
					CAFile: "testdata/does-not-exist.pem",
				},
			},
		},
		Listener: confighttp.ServerConfig{
			NetAddr: confignet.AddrConfig{Endpoint: "127.0.0.1:0"},
		},
	}

	factory := NewFactory()
	_, err := factory.Create(context.Background(), extensiontest.NewNopSettings(typ), cfg)
	require.ErrorContains(t, err, "load upstream TLS config")
}

func TestResolveAgentID(t *testing.T) {
	t.Run("configured value wins", func(t *testing.T) {
		ts := extensiontest.NewNopSettings(typ).TelemetrySettings
		ts.Resource.Attributes().PutStr(serviceInstanceIDKey, "from-resource")
		require.Equal(t, "from-config", resolveAgentID(" from-config ", ts))
	})

	t.Run("falls back to service.instance.id", func(t *testing.T) {
		ts := extensiontest.NewNopSettings(typ).TelemetrySettings
		ts.Resource.Attributes().PutStr(serviceInstanceIDKey, "from-resource")
		require.Equal(t, "from-resource", resolveAgentID("", ts))
	})

	t.Run("ignores empty service.instance.id", func(t *testing.T) {
		ts := extensiontest.NewNopSettings(typ).TelemetrySettings
		ts.Resource.Attributes().PutStr(serviceInstanceIDKey, "  ")
		require.Equal(t, "", resolveAgentID("", ts))
	})

	t.Run("nothing available", func(t *testing.T) {
		ts := extensiontest.NewNopSettings(typ).TelemetrySettings
		require.Equal(t, "", resolveAgentID("", ts))
	})
}

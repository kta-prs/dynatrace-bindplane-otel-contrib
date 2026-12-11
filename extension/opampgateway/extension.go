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
	"fmt"

	"github.com/dynatrace/dynatrace-bindplane-otel-contrib/extension/opampgateway/internal/gateway"
	"github.com/dynatrace/dynatrace-bindplane-otel-contrib/extension/opampgateway/internal/metadata"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/config/configauth"
	"go.opentelemetry.io/collector/extension/extensionauth"
	"go.uber.org/zap"
)

// OpAMPGateway is the OTel extension wrapper around the internal gateway implementation.
type OpAMPGateway struct {
	gateway           *gateway.Gateway
	config            *Config
	telemetry         *metadata.TelemetryBuilder
	logger            *zap.Logger
	buildInfo         component.BuildInfo
	telemetrySettings component.TelemetrySettings
}

// Dependencies ensures the authenticator starts before TLS files are loaded.
func (o *OpAMPGateway) Dependencies() []component.ID {
	if o.config.Server.Auth == nil {
		return nil
	}
	return []component.ID{*o.config.Server.Auth}
}

// Start starts the OpAMP gateway extension.
func (o *OpAMPGateway) Start(ctx context.Context, host component.Host) error {
	if o.config.Server.Auth != nil {
		auth, err := (configauth.Config{AuthenticatorID: *o.config.Server.Auth}).GetHTTPClientAuthenticator(ctx, host.GetExtensions())
		if err != nil {
			return fmt.Errorf("resolve upstream authenticator: %w", err)
		}
		if err := o.initialize(ctx, auth); err != nil {
			return err
		}
	}
	return o.gateway.Start(ctx, host, o.telemetrySettings)
}

func (o *OpAMPGateway) initialize(ctx context.Context, auth extensionauth.HTTPClient) error {
	tlsConfig, err := o.config.Server.TLS.LoadTLSConfig(ctx)
	if err != nil {
		return fmt.Errorf("load upstream TLS config: %w", err)
	}
	o.gateway = gateway.New(o.logger, gateway.Settings{
		UpstreamOpAMPAddress: o.config.Server.Endpoint,
		Headers:              o.config.Server.Headers,
		TLSConfig:            tlsConfig,
		UpstreamConnections:  o.config.Server.Connections,
		OpAMPServer:          o.config.Listener,
		BuildInfo:            o.buildInfo,
		AgentID:              resolveAgentID(o.config.Server.AgentID, o.telemetrySettings),
		Authenticator:        auth,
	}, o.telemetry)
	return nil
}

// Shutdown stops the OpAMP gateway extension.
func (o *OpAMPGateway) Shutdown(ctx context.Context) error {
	if o.gateway == nil {
		return nil
	}
	return o.gateway.Shutdown(ctx)
}

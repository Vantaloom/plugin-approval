// Package jev is builtin.jev (L75), the JEV semantic guardrail. It picks a jev channel from the
// model gateway (the channel's endpoint, key and proxy stay there), keeps the JEV settings, and scores commands for
// whoever asks (auto approval today) through the gateway's EvaluateSystemOne — the only way anything reaches JEV.
package jev

import (
	"net/http"

	"vantaloom.dev/plugins/approval/jev/service"
	"vantaloom.dev/proto/gen/vantaloom/plugins/jev/v1/jevv1connect"
	"vantaloom.dev/proto/gen/vantaloom/plugins/model_gateway/v1/model_gatewayv1connect"
	"vantaloom.dev/sdk/go/plugin"
	"vantaloom.dev/sdk/go/transport"
)

// Mount starts builtin.jev.
func Mount(env plugin.RuntimeEnv, scope *plugin.Scope, mux *http.ServeMux) error {
	svc, err := service.New(service.Options{
		DataDir: env.DataDir,
		Gateway: model_gatewayv1connect.NewModelGatewayServiceClient(env.CapabilityClient("model-gateway"), env.KernelURL),
		Preview: service.NewDeletePreviewer(),
	})
	if err != nil {
		return err
	}
	// Keeps the connection to the jev channel warm while it is wanted (service/warm_connection.go).
	go svc.RunKeepAlive(scope.Context())
	path, h := jevv1connect.NewJevServiceHandler(svc, transport.DefaultHandlerOptions()...)
	mux.Handle(path, h)
	return nil
}

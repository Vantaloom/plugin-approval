// Package gate is builtin.auto-approval (L75): the command gate behind harness's policy
// gate in approval and auto mode — the mechanical classifier, JEV (builtin.jev), the decision ladder, the approval
// model (pre-screen, binary second pass, stand-in scorer), appeals, danger reflection (builtin.danger-reflection)
// and the guardrail window — plus one record per decision (deleted with its conversation; storage.usage.auto-approval).
package gate

import (
	"net/http"
	"net/url"
	"strconv"

	"vantaloom.dev/plugins/approval/gate/mechanical"
	"vantaloom.dev/plugins/approval/gate/service"
	"vantaloom.dev/proto/gen/vantaloom/plugins/auto_approval/v1/auto_approvalv1connect"
	"vantaloom.dev/proto/gen/vantaloom/plugins/conversations/v1/conversationsv1connect"
	"vantaloom.dev/proto/gen/vantaloom/plugins/danger_reflection/v1/danger_reflectionv1connect"
	"vantaloom.dev/proto/gen/vantaloom/plugins/jev/v1/jevv1connect"
	"vantaloom.dev/proto/gen/vantaloom/plugins/model_gateway/v1/model_gatewayv1connect"
	"vantaloom.dev/proto/gen/vantaloom/storage/v1/storagev1connect"
	"vantaloom.dev/sdk/go/convlife"
	"vantaloom.dev/sdk/go/plugin"
	"vantaloom.dev/sdk/go/transport"
)

// Mount starts builtin.auto-approval.
func Mount(env plugin.RuntimeEnv, scope *plugin.Scope, mux *http.ServeMux) error {
	// control_plane_write: a command that writes to this machine's own kernel (its loopback port) is a
	// self-privilege-escalation and stays risky whatever the settings say.
	if u, err := url.Parse(env.KernelURL); err == nil {
		if port, err := strconv.Atoi(u.Port()); err == nil && port > 0 {
			mechanical.SetControlPlanePortsProvider(func() []int { return []int{port} })
		}
	}
	convs := conversationsv1connect.NewConversationsServiceClient(env.CapabilityClient("conversations"), env.KernelURL)
	svc, err := service.New(service.Options{
		DataDir:       env.DataDir,
		Jev:           jevv1connect.NewJevServiceClient(env.CapabilityClient("jev"), env.KernelURL),
		Reflector:     danger_reflectionv1connect.NewDangerReflectionServiceClient(env.CapabilityClient("danger-reflection"), env.KernelURL),
		Gateway:       model_gatewayv1connect.NewModelGatewayServiceClient(env.CapabilityClient("model-gateway"), env.KernelURL),
		Conversations: convs,
	})
	if err != nil {
		return err
	}
	scope.OnDispose(svc.Close)
	path, h := auto_approvalv1connect.NewAutoApprovalServiceHandler(svc, transport.DefaultHandlerOptions()...)
	mux.Handle(path, h)
	// A deleted conversation's gate records go with it (service/conversation_data.go).
	if env.KernelURL != "" {
		go convlife.Follow(scope.Context(), "auto-approval", convs, svc.DropDeletedConversations, svc.ForgetConversation)
	}
	// Storage usage (L53): reached through the `storage.usage.auto-approval` capability, not a route.
	usagePath, usageHandler := storagev1connect.NewStorageUsageProviderServiceHandler(service.NewStorageUsage(svc), transport.DefaultHandlerOptions()...)
	mux.Handle(usagePath, usageHandler)
	return nil
}

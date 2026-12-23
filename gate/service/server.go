package service

import (
	"context"
	"strings"

	"connectrpc.com/connect"

	"vantaloom.dev/plugins/approval/gate/mechanical"
	aav1 "vantaloom.dev/proto/gen/vantaloom/plugins/auto_approval/v1"
	jevv1 "vantaloom.dev/proto/gen/vantaloom/plugins/jev/v1"
)

func (s *Service) GetAutoApprovalSettings(_ context.Context, _ *connect.Request[aav1.GetAutoApprovalSettingsRequest]) (*connect.Response[aav1.GetAutoApprovalSettingsResponse], error) {
	cur, _ := s.settings.Get()
	return connect.NewResponse(&aav1.GetAutoApprovalSettingsResponse{
		Settings:           settingsToProto(cur),
		Defaults:           defaultsProto(),
		TunableRiskFactors: append([]string(nil), mechanical.TunableRiskFactors...),
	}), nil
}

func (s *Service) UpdateAutoApprovalSettings(_ context.Context, req *connect.Request[aav1.UpdateAutoApprovalSettingsRequest]) (*connect.Response[aav1.UpdateAutoApprovalSettingsResponse], error) {
	next, err := settingsFromProto(req.Msg.GetSettings())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	saved, _, err := s.settings.Update(0, func(Settings) (Settings, error) { return next, nil })
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(&aav1.UpdateAutoApprovalSettingsResponse{Settings: settingsToProto(saved)}), nil
}

func (s *Service) GetGateRecord(_ context.Context, req *connect.Request[aav1.GetGateRecordRequest]) (*connect.Response[aav1.GetGateRecordResponse], error) {
	conv, call := strings.TrimSpace(req.Msg.GetConversationId()), strings.TrimSpace(req.Msg.GetToolCallId())
	if conv == "" || call == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errNoConversation)
	}
	rec, err := s.records.get(conv, call)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(&aav1.GetGateRecordResponse{Record: rec}), nil
}

func (s *Service) ListGateRecords(_ context.Context, req *connect.Request[aav1.ListGateRecordsRequest]) (*connect.Response[aav1.ListGateRecordsResponse], error) {
	conv := strings.TrimSpace(req.Msg.GetConversationId())
	if conv == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errNoConversation)
	}
	recs, err := s.records.list(conv, int(req.Msg.GetLimit()))
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(&aav1.ListGateRecordsResponse{Records: recs}), nil
}

// WarmGate: a turn that goes through this gate is starting — warm what the gate will call (the JEV connection) so
// the first command does not pay the cold start (L75 phase 2). Unrestricted mode never comes here.
func (s *Service) WarmGate(ctx context.Context, req *connect.Request[aav1.WarmGateRequest]) (*connect.Response[aav1.WarmGateResponse], error) {
	out := &aav1.WarmGateResponse{}
	if strings.TrimSpace(req.Msg.GetModeId()) == "" || mechanical.NormalizeMode(req.Msg.GetModeId()) == mechanical.ModeUnrestricted {
		return connect.NewResponse(out), nil
	}
	if s.jev == nil {
		out.JevNote = "unavailable"
		return connect.NewResponse(out), nil
	}
	res, err := s.jev.WarmJev(ctx, connect.NewRequest(&jevv1.WarmJevRequest{ConversationId: req.Msg.GetConversationId()}))
	if err != nil {
		out.JevNote = err.Error()
		return connect.NewResponse(out), nil
	}
	out.JevWarmed = res.Msg.GetWarmed()
	out.JevNote = res.Msg.GetSkippedReason()
	if f := strings.TrimSpace(res.Msg.GetFailure()); f != "" {
		out.JevNote = f
	}
	return connect.NewResponse(out), nil
}

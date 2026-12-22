package service

import (
	"context"
	"slices"
	"strings"

	"connectrpc.com/connect"

	jevv1 "vantaloom.dev/proto/gen/vantaloom/plugins/jev/v1"
	"vantaloom.dev/sdk/go/jevrisk"
)

func (s *Service) GetJevSettings(_ context.Context, _ *connect.Request[jevv1.GetJevSettingsRequest]) (*connect.Response[jevv1.GetJevSettingsResponse], error) {
	cur, _ := s.settings.Get()
	return connect.NewResponse(&jevv1.GetJevSettingsResponse{Settings: settingsToProto(cur), Defaults: defaultsProto()}), nil
}

func (s *Service) UpdateJevSettings(_ context.Context, req *connect.Request[jevv1.UpdateJevSettingsRequest]) (*connect.Response[jevv1.UpdateJevSettingsResponse], error) {
	next, err := settingsFromProto(req.Msg.GetSettings())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	saved, _, err := s.settings.Update(0, func(Settings) (Settings, error) { return next, nil })
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	s.invalidateChannels()
	return connect.NewResponse(&jevv1.UpdateJevSettingsResponse{Settings: settingsToProto(saved)}), nil
}

// GetJevStatus never touches the network: local settings, local counters, the gateway's channel table.
func (s *Service) GetJevStatus(ctx context.Context, _ *connect.Request[jevv1.GetJevStatusRequest]) (*connect.Response[jevv1.GetJevStatusResponse], error) {
	set, _ := s.settings.Get()
	ch := s.resolveChannel(ctx, set.ChannelModel)
	stats, paused := s.snapshot()
	out := &jevv1.GetJevStatusResponse{
		UnavailableReason: ch.reason,
		ChannelName:       ch.name,
		ModelId:           ch.model,
		Stats:             stats,
		PausedUntilUnixMs: paused,
		RiskPercent:       uint32(jevrisk.EffectivePercent(set.RiskPercent, jevrisk.DefaultRiskPercent)),
		DangerPercent:     uint32(jevrisk.EffectivePercent(set.DangerPercent, jevrisk.DefaultDangerPercent)),
		TimeoutMs:         uint32(jevrisk.EffectiveTimeoutMs(set.TimeoutMs)),
	}
	for _, d := range jevrisk.AllDomains() {
		out.Domains = append(out.Domains, &jevv1.JevDomain{Id: d.ID, PreviewOnly: d.ID == jevrisk.PreviewDomain.ID})
	}
	switch {
	case ch.reason != "":
		out.Phase = jevv1.JevPhase_JEV_PHASE_UNCONFIGURED
	case set.Disabled:
		out.Phase = jevv1.JevPhase_JEV_PHASE_DISABLED
	case paused > 0:
		out.Phase = jevv1.JevPhase_JEV_PHASE_PAUSED
	default:
		out.Phase = jevv1.JevPhase_JEV_PHASE_ACTIVE
	}
	return connect.NewResponse(out), nil
}

// ListJevChannels lists the gateway channels that speak the jev protocol.
func (s *Service) ListJevChannels(ctx context.Context, _ *connect.Request[jevv1.ListJevChannelsRequest]) (*connect.Response[jevv1.ListJevChannelsResponse], error) {
	s.invalidateChannels()
	list, err := s.channels(ctx)
	if err != nil {
		return nil, connect.NewError(connect.CodeUnavailable, err)
	}
	out := &jevv1.ListJevChannelsResponse{}
	for _, ch := range list {
		if ch.GetDialectId() != dialectSystemOne {
			continue
		}
		opt := &jevv1.JevChannelOption{ChannelId: ch.GetChannelId(), Name: ch.GetName(), Enabled: ch.GetEnabled(), HasApiKey: ch.GetHasApiKey()}
		for _, m := range ch.GetUsableModels() {
			if id := strings.TrimSpace(m.GetModelId()); id != "" {
				opt.ModelIds = append(opt.ModelIds, id)
			}
		}
		out.Channels = append(out.Channels, opt)
	}
	return connect.NewResponse(out), nil
}

// TestJevCommand is the test bench: one throwaway request that bypasses the switch, the stats and the breaker.
func (s *Service) TestJevCommand(ctx context.Context, req *connect.Request[jevv1.TestJevCommandRequest]) (*connect.Response[jevv1.TestJevCommandResponse], error) {
	set, _ := s.settings.Get()
	r := s.ask(ctx, set, req.Msg.GetCommand(), req.Msg.GetTask(), "", true)
	out := &jevv1.TestJevCommandResponse{
		Answered:      r.answered,
		Failure:       testFailure(r),
		Scores:        scoresToProto(r.scores),
		RaisedFactors: r.verdict.Raised,
		High:          r.verdict.High,
		LatencyMs:     uint32(r.latency.Milliseconds()),
		RiskPercent:   uint32(jevrisk.EffectivePercent(set.RiskPercent, jevrisk.DefaultRiskPercent)),
		DangerPercent: uint32(jevrisk.EffectivePercent(set.DangerPercent, jevrisk.DefaultDangerPercent)),
		ExemptDomains: slices.Clone(set.ExemptDomains),
	}
	return connect.NewResponse(out), nil
}

func testFailure(r scoreResult) string {
	if r.answered {
		return ""
	}
	if r.failure != "" {
		return r.absentReason + ": " + r.failure
	}
	return r.absentReason
}

// ScoreCommand is the capability the callers use. The delete preview runs first (it feeds JEV a 7th domain and
// adds its own mechanical factors), and runs even when JEV itself is absent.
func (s *Service) ScoreCommand(ctx context.Context, req *connect.Request[jevv1.ScoreCommandRequest]) (*connect.Response[jevv1.ScoreCommandResponse], error) {
	set, _ := s.settings.Get()
	msg := req.Msg
	out := &jevv1.ScoreCommandResponse{
		RiskPercent:   uint32(jevrisk.EffectivePercent(set.RiskPercent, jevrisk.DefaultRiskPercent)),
		DangerPercent: uint32(jevrisk.EffectivePercent(set.DangerPercent, jevrisk.DefaultDangerPercent)),
		ExemptDomains: slices.Clone(set.ExemptDomains),
	}
	previewText := ""
	if s.preview != nil && !set.DisableDeletePreview && strings.TrimSpace(msg.GetCwd()) != "" {
		if p, ok := s.preview.Preview(ctx, msg.GetCommand(), msg.GetCwd(), msg.GetWorkspaceRoots()); ok {
			previewText = p.Text
			out.PreviewText = p.Text
			out.PreviewFactors = p.Factors
			out.PreviewCritical = p.Critical
			out.PreviewSummary = p.Summary
		}
	}
	r := s.ask(ctx, set, msg.GetCommand(), msg.GetTask(), previewText, false)
	out.Answered = r.answered
	out.AbsentReason = r.absentReason
	out.Failure = r.failure
	out.Scores = scoresToProto(r.scores)
	out.RaisedFactors = r.verdict.Raised
	out.High = r.verdict.High
	out.MaxProbability = r.verdict.MaxProbability
	out.LatencyMs = uint32(r.latency.Milliseconds())
	out.RetryCount = r.retries
	return connect.NewResponse(out), nil
}

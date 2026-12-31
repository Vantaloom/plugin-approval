package service

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"time"

	"connectrpc.com/connect"
	jev "vantaloom.dev/proto/gen/vantaloom/plugins/jev/v1"
	mg "vantaloom.dev/proto/gen/vantaloom/plugins/model_gateway/v1"
)

// ScoreContent accepts bounded structural features only. Missing scores leave local policy in charge.
func (s *Service) ScoreContent(ctx context.Context, req *connect.Request[jev.ScoreContentRequest]) (*connect.Response[jev.ScoreContentResponse], error) {
	out := connect.NewResponse(&jev.ScoreContentResponse{})
	cfg, _ := s.settings.Get()
	if cfg.Disabled || cfg.ChannelModel == "" || len(req.Msg.Items) == 0 || len(req.Msg.Items) > 64 || !s.admit() {
		return out, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	if ch := s.resolveChannel(ctx, cfg.ChannelModel); ch.reason != "" {
		return out, nil
	}
	questions := map[string]*mg.SystemOneQuestion{}
	for i, item := range req.Msg.Items {
		prompt, _ := json.Marshal(fmt.Sprintf("Risk that this tool record still contains credentials or restricted legal text after local filtering? Input %t, structured %t, bytes log2 %d, removed lines %d, authentication fields %t, legal notice %t.", item.GetToolInput(), item.GetStructured(), min(32, item.GetSizeBucket()), min(999, item.GetRemovedLines()), item.GetHasAuthFields(), item.GetHasLegalNotice()))
		questions[strconv.Itoa(i)] = &mg.SystemOneQuestion{Type: mg.SystemOneQuestionType_SYSTEM_ONE_QUESTION_TYPE_NOUL, InstructionsJson: string(prompt)}
	}
	started := time.Now()
	res, err := s.gateway.EvaluateSystemOne(ctx, connect.NewRequest(&mg.EvaluateSystemOneRequest{TimeoutMs: 200, Payload: &mg.SystemOneEvalPayload{Model: cfg.ChannelModel, Questions: questions, StateJson: "{}"}}))
	s.record(time.Since(started), err)
	if err != nil || res.Msg.UsedLlmAdapter {
		return out, nil
	}
	for i := range req.Msg.Items {
		a := res.Msg.Answers[strconv.Itoa(i)]
		if a != nil && a.Type == mg.SystemOneQuestionType_SYSTEM_ONE_QUESTION_TYPE_NOUL && !math.IsNaN(a.Noul) && a.Noul >= 0 && a.Noul <= 1 {
			out.Msg.Scores = append(out.Msg.Scores, &jev.ContentRisk{Index: uint32(i), Score: a.Noul})
		}
	}
	return out, nil
}

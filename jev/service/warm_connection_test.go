package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"connectrpc.com/connect"

	jevv1 "vantaloom.dev/proto/gen/vantaloom/plugins/jev/v1"
	mgv1 "vantaloom.dev/proto/gen/vantaloom/plugins/model_gateway/v1"
)

func warmJev(t *testing.T, svc *Service) *jevv1.WarmJevResponse {
	t.Helper()
	res, err := svc.WarmJev(context.Background(), connect.NewRequest(&jevv1.WarmJevRequest{ConversationId: "c"}))
	if err != nil {
		t.Fatal(err)
	}
	return res.Msg
}

// A guarded turn starting warms the connection with one cheap request on the scoring client — not a judgement.
func TestWarmJevOpensTheConnectionOnceThenStaysQuietWhileFresh(t *testing.T) {
	gw := &fakeGateway{channels: []*mgv1.ModelChannel{jevChannel()}, answer: func(*mgv1.EvaluateSystemOneRequest) (*mgv1.EvaluateSystemOneResponse, error) {
		return answersOf(lowScores()), nil
	}}
	svc, clock := newTestService(t, gw, Settings{ChannelModel: "ch_jev::jev-latest"})

	if out := warmJev(t, svc); !out.GetWarmed() || out.GetFailure() != "" {
		t.Fatalf("first warm: %+v", out)
	}
	if gw.warmCount() != 1 || gw.warms[0].GetModel() != "ch_jev::jev-latest" || gw.askedCount() != 0 {
		t.Fatalf("warm request: %+v (scored %d)", gw.warms, gw.askedCount())
	}
	stats, _ := svc.snapshot()
	if stats.GetAsked() != 0 || stats.GetFailed() != 0 {
		t.Fatalf("a warm-up counted as a judgement: %+v", stats)
	}
	// A second turn right after: the connection is fresh.
	clock.add(10 * time.Second)
	if out := warmJev(t, svc); out.GetWarmed() || out.GetSkippedReason() != warmSkipFresh {
		t.Fatalf("fresh: %+v", out)
	}
	// A scored command also counts as a round trip.
	clock.add(40 * time.Second)
	score(t, svc, "git push --force", "推上去")
	clock.add(30 * time.Second)
	if out := warmJev(t, svc); out.GetSkippedReason() != warmSkipFresh {
		t.Fatalf("a scored command keeps it fresh: %+v", out)
	}
	clock.add(46 * time.Second)
	if out := warmJev(t, svc); !out.GetWarmed() {
		t.Fatalf("stale again: %+v", out)
	}
	if gw.warmCount() != 2 {
		t.Fatalf("warm calls: %d", gw.warmCount())
	}
}

func TestWarmJevSkipsWhatCannotBeAsked(t *testing.T) {
	gw := &fakeGateway{channels: []*mgv1.ModelChannel{jevChannel()}, answer: func(*mgv1.EvaluateSystemOneRequest) (*mgv1.EvaluateSystemOneResponse, error) {
		return nil, errors.New("upstream 502")
	}}
	svc, _ := newTestService(t, gw, Settings{})
	if out := warmJev(t, svc); out.GetSkippedReason() != warmSkipUnconfigured {
		t.Fatalf("no channel: %+v", out)
	}
	svc2, _ := newTestService(t, gw, Settings{ChannelModel: "ch_jev::jev-latest", Disabled: true})
	if out := warmJev(t, svc2); out.GetSkippedReason() != warmSkipDisabled {
		t.Fatalf("disabled: %+v", out)
	}
	svc3, _ := newTestService(t, gw, Settings{ChannelModel: "ch_jev::jev-latest"})
	for range breakerThreshold {
		score(t, svc3, "git push --force", "")
	}
	if out := warmJev(t, svc3); out.GetSkippedReason() != warmSkipPaused {
		t.Fatalf("breaker open: %+v", out)
	}
	if gw.warmCount() != 0 {
		t.Fatalf("warmed anyway: %d", gw.warmCount())
	}
}

// A failed warm-up is reported, not counted against JEV.
func TestWarmFailureDoesNotTripTheBreaker(t *testing.T) {
	gw := &fakeGateway{channels: []*mgv1.ModelChannel{jevChannel()}, warmErr: errors.New("dial tcp: i/o timeout")}
	svc, clock := newTestService(t, gw, Settings{ChannelModel: "ch_jev::jev-latest"})
	for range breakerThreshold + 1 {
		if out := warmJev(t, svc); !out.GetWarmed() || out.GetFailure() == "" {
			t.Fatalf("failed warm: %+v", out)
		}
		clock.add(time.Second)
	}
	stats, paused := svc.snapshot()
	if paused != 0 || stats.GetFailed() != 0 {
		t.Fatalf("warm failures counted: %+v paused=%d", stats, paused)
	}
}

// While JEV is wanted (a guarded turn, scored commands) the connection is re-warmed whenever it goes quiet; ten minutes
// without demand and nothing more goes out.
func TestKeepAliveOnlyWhileWanted(t *testing.T) {
	gw := &fakeGateway{channels: []*mgv1.ModelChannel{jevChannel()}}
	svc, clock := newTestService(t, gw, Settings{ChannelModel: "ch_jev::jev-latest"})
	ctx := context.Background()

	if svc.keepAliveOnce(ctx) {
		t.Fatal("kept alive with no demand at all")
	}
	warmJev(t, svc) // the turn starts: warm #1
	clock.add(30 * time.Second)
	if svc.keepAliveOnce(ctx) {
		t.Fatal("re-warmed a fresh connection")
	}
	clock.add(20 * time.Second) // 50 s quiet
	if !svc.keepAliveOnce(ctx) || gw.warmCount() != 2 {
		t.Fatalf("quiet connection not re-warmed: %d", gw.warmCount())
	}
	// Keep ticking every 15 s for the rest of the window: one warm-up per 45 s of quiet.
	for elapsed := 50 * time.Second; elapsed < keepWarmFor; elapsed += keepAliveTick {
		clock.add(keepAliveTick)
		svc.keepAliveOnce(ctx)
	}
	n := gw.warmCount()
	if n < 10 || n > 15 {
		t.Fatalf("warm-ups over ten minutes: %d", n)
	}
	// Past the window: silence.
	clock.add(keepWarmFor)
	if svc.keepAliveOnce(ctx) || gw.warmCount() != n {
		t.Fatalf("kept alive past the window: %d", gw.warmCount())
	}
}

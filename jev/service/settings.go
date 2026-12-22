package service

import (
	"fmt"
	"slices"
	"strings"

	jevv1 "vantaloom.dev/proto/gen/vantaloom/plugins/jev/v1"
	"vantaloom.dev/sdk/go/jevrisk"
)

// Settings is the stored JEV configuration (<data>/jev/settings.json). Zero values mean the built-in default
// (legacy agentSafety convention): a zero threshold or timeout is not "off".
type Settings struct {
	DisableRollbackScores     bool     `json:"disableRollbackScores"`
	RollbackBatch             uint32   `json:"rollbackBatch"`
	RollbackIntervalMs        uint32   `json:"rollbackIntervalMs"`
	RollbackConfidencePercent uint32   `json:"rollbackConfidencePercent"`
	RollbackRounds            uint32   `json:"rollbackRounds"`
	RollbackIdleSec           uint32   `json:"rollbackIdleSec"`
	ChannelModel              string   `json:"channelModel"`
	Disabled                  bool     `json:"disabled"`
	RiskPercent               uint32   `json:"riskPercent"`
	DangerPercent             uint32   `json:"dangerPercent"`
	TimeoutMs                 uint32   `json:"timeoutMs"`
	ExemptDomains             []string `json:"exemptDomains"`
	DisableDeletePreview      bool     `json:"disableDeletePreview"`
}

// DefaultSettings: no channel picked; everything else at the legacy defaults.
var DefaultSettings = Settings{ExemptDomains: []string{}}

func (s Settings) riskThreshold() float64 {
	return float64(jevrisk.EffectivePercent(s.RiskPercent, jevrisk.DefaultRiskPercent)) / 100
}

func (s Settings) dangerThreshold() float64 {
	return float64(jevrisk.EffectivePercent(s.DangerPercent, jevrisk.DefaultDangerPercent)) / 100
}

func (s Settings) exemptSet() map[string]bool {
	if len(s.ExemptDomains) == 0 {
		return nil
	}
	out := make(map[string]bool, len(s.ExemptDomains))
	for _, d := range s.ExemptDomains {
		out[d] = true
	}
	return out
}

func settingsToProto(s Settings) *jevv1.JevSettings {
	return &jevv1.JevSettings{
		ChannelModel:          s.ChannelModel,
		Disabled:              s.Disabled,
		RiskPercent:           s.RiskPercent,
		DangerPercent:         s.DangerPercent,
		TimeoutMs:             s.TimeoutMs,
		ExemptDomains:         slices.Clone(s.ExemptDomains),
		DisableDeletePreview:  s.DisableDeletePreview,
		DisableRollbackScores: s.DisableRollbackScores, RollbackBatch: s.RollbackBatch, RollbackIntervalMs: s.RollbackIntervalMs,
		RollbackConfidencePercent: s.RollbackConfidencePercent, RollbackRounds: s.RollbackRounds, RollbackIdleSec: s.RollbackIdleSec,
	}
}

func defaultsProto() *jevv1.JevSettings {
	return &jevv1.JevSettings{
		RiskPercent:   jevrisk.DefaultRiskPercent,
		RollbackBatch: 24, RollbackIntervalMs: 250, RollbackConfidencePercent: 70, RollbackRounds: 3, RollbackIdleSec: 30,
		DangerPercent: jevrisk.DefaultDangerPercent,
		TimeoutMs:     jevrisk.DefaultTimeoutMs,
		ExemptDomains: []string{},
	}
}

// settingsFromProto validates what the settings page sends. The page blocks out-of-range numbers, so one arriving
// here is a broken client, not a value to fall back from.
func settingsFromProto(in *jevv1.JevSettings) (Settings, error) {
	if in == nil {
		return Settings{}, fmt.Errorf("settings are required")
	}
	out := Settings{
		ChannelModel:          strings.TrimSpace(in.GetChannelModel()),
		Disabled:              in.GetDisabled(),
		RiskPercent:           in.GetRiskPercent(),
		DangerPercent:         in.GetDangerPercent(),
		TimeoutMs:             in.GetTimeoutMs(),
		DisableDeletePreview:  in.GetDisableDeletePreview(),
		DisableRollbackScores: in.DisableRollbackScores, RollbackBatch: in.RollbackBatch, RollbackIntervalMs: in.RollbackIntervalMs,
		RollbackConfidencePercent: in.RollbackConfidencePercent, RollbackRounds: in.RollbackRounds, RollbackIdleSec: in.RollbackIdleSec,
		ExemptDomains: []string{},
	}
	if out.ChannelModel != "" && !strings.Contains(out.ChannelModel, "::") {
		return Settings{}, fmt.Errorf("channel model %q is not <channel id>::<model id>", out.ChannelModel)
	}
	if out.RollbackConfidencePercent > 100 || out.RollbackBatch > 256 || out.RollbackIntervalMs > 60000 || out.RollbackRounds > 1000 || out.RollbackIdleSec > 3600 {
		return Settings{}, fmt.Errorf("invalid rollback scoring budget")
	}
	if out.RiskPercent > 100 || out.DangerPercent > 100 {
		return Settings{}, fmt.Errorf("thresholds are percentages (1–100)")
	}
	if out.TimeoutMs != 0 && (out.TimeoutMs < jevrisk.MinTimeoutMs || out.TimeoutMs > jevrisk.MaxTimeoutMs) {
		return Settings{}, fmt.Errorf("timeout must be %d–%d ms", jevrisk.MinTimeoutMs, jevrisk.MaxTimeoutMs)
	}
	seen := map[string]bool{}
	for _, d := range in.GetExemptDomains() {
		d = strings.TrimSpace(d)
		if d == "" || seen[d] {
			continue
		}
		if !jevrisk.IsDomain(d) {
			return Settings{}, fmt.Errorf("unknown risk domain %q", d)
		}
		seen[d] = true
		out.ExemptDomains = append(out.ExemptDomains, d)
	}
	return out, nil
}

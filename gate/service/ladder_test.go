package service

import (
	"testing"

	"vantaloom.dev/plugins/approval/gate/mechanical"
)

// Ported from legacy command_ladder_test.go (the subagent / project-tightening rungs are not in phase 1).

func riskyFactorDriven(factors ...string) mechanical.Classification {
	return mechanical.Classification{Safety: mechanical.Risky, Reason: "命令含风险因素", RiskFactors: factors, FactorDriven: true}
}

func dangerousCls(reason string) mechanical.Classification {
	return mechanical.Classification{Safety: mechanical.Dangerous, Reason: reason, RiskFactors: []string{"system_destructive"}}
}

func autoInput(c mechanical.Classification) gateInput {
	return gateInput{Mode: mechanical.ModeAuto, Classification: c, HasApprovalModel: true, SelfReflection: true}
}

func TestAutoModeNeverShowsACardOrAsksTheJudge(t *testing.T) {
	for _, c := range []mechanical.Classification{riskyFactorDriven("recursive_deletion"), riskyFactorDriven("git_destructive", "force_flag")} {
		for _, answered := range []bool{false, true} {
			for _, high := range []bool{false, true} {
				in := autoInput(c)
				in.SemanticAnswered, in.SemanticHigh, in.ScreenAttempted = answered, high && answered, true
				plan := planGate(in)
				if plan.Step == stepHumanGate || plan.Step == stepAIJudge {
					t.Fatalf("auto mode reached %v (answered=%v high=%v)", plan.Ledger, answered, high)
				}
			}
		}
	}
}

func TestAutoModeIncidentalOnlyRunsDirectly(t *testing.T) {
	in := autoInput(riskyFactorDriven("network_access", "process_management"))
	if plan := planGate(in); plan.Step != stepExecute || plan.Ledger != "autoLow" {
		t.Fatalf("incidental: %+v", plan)
	}
	in.SemanticAnswered, in.SemanticHigh = true, true
	if plan := planGate(in); plan.Step != stepSelfReflection {
		t.Fatalf("semantic high must not take the incidental shortcut: %+v", plan)
	}
	declared := autoInput(mechanical.Classification{Safety: mechanical.Risky, Reason: "插件声明", RiskFactors: []string{"network_access"}})
	if plan := planGate(declared); plan.Step != stepSemanticScreen {
		t.Fatalf("a declared risk is not incidental: %+v", plan)
	}
}

func TestAutoModeFollowsTheSemanticScore(t *testing.T) {
	in := autoInput(riskyFactorDriven("recursive_deletion", "semantic_dangerous_operation"))
	in.SemanticAnswered = true
	if plan := planGate(in); plan.Step != stepExecute || plan.Ledger != "autoScreened" {
		t.Fatalf("scored below high: %+v", plan)
	}
	in.SemanticHigh = true
	if plan := planGate(in); plan.Step != stepSelfReflection || plan.Ledger != "selfReflection" {
		t.Fatalf("high: %+v", plan)
	}
	in.SelfReflection = false
	if plan := planGate(in); plan.Step != stepDangerWindow || plan.Ledger != "dangerWindow" {
		t.Fatalf("window setting: %+v", plan)
	}
}

func TestAutoModeApprovalModelStandsInForJev(t *testing.T) {
	in := autoInput(riskyFactorDriven("recursive_deletion"))
	if plan := planGate(in); plan.Step != stepSemanticScreen || plan.Ledger != "autoScreen" {
		t.Fatalf("stand-in: %+v", plan)
	}
	low := in
	low.ScreenAttempted, low.SemanticAnswered = true, true
	if plan := planGate(low); plan.Step != stepExecute || plan.Ledger != "autoScreened" {
		t.Fatalf("stand-in low: %+v", plan)
	}
	high := low
	high.SemanticHigh = true
	if plan := planGate(high); plan.Step != stepSelfReflection {
		t.Fatalf("stand-in high: %+v", plan)
	}
	failed := in
	failed.ScreenAttempted = true
	if plan := planGate(failed); plan.Step != stepSelfReflection {
		t.Fatalf("stand-in failed: %+v", plan)
	}
}

func TestAutoModeWithoutAnyScreenerReflects(t *testing.T) {
	in := autoInput(riskyFactorDriven("git_destructive"))
	in.HasApprovalModel = false
	if plan := planGate(in); plan.Step != stepSelfReflection {
		t.Fatalf("no screener: %+v", plan)
	}
	in.Classification = riskyFactorDriven("network_access")
	if plan := planGate(in); plan.Step != stepExecute || plan.Ledger != "autoLow" {
		t.Fatalf("incidental without screener: %+v", plan)
	}
}

func TestHardRefusesSystemDestructionInBothModes(t *testing.T) {
	for _, mode := range []string{mechanical.ModeAuto, mechanical.ModeApproval} {
		for _, high := range []bool{false, true} {
			in := autoInput(dangerousCls("磁盘格式化"))
			in.Mode = mode
			in.SemanticAnswered, in.SemanticHigh = high, high
			if plan := planGate(in); plan.Step != stepHardRefuse || plan.Ledger != "hardRefuse" {
				t.Fatalf("%s high=%v: %+v", mode, high, plan)
			}
		}
	}
}

func TestAcceptEditsGetsThePrefilter(t *testing.T) {
	in := gateInput{Mode: mechanical.ModeApproval, Classification: riskyFactorDriven("git_destructive"), HasApprovalModel: true}
	if plan := planGate(in); plan.Step != stepAIJudge || plan.Ledger != "prefilter" {
		t.Fatalf("prefilter: %+v", plan)
	}
	in.DisablePrefilter = true
	if plan := planGate(in); plan.Step != stepHumanGate || plan.Ledger != "human" {
		t.Fatalf("prefilter off: %+v", plan)
	}
	in.DisablePrefilter, in.HasApprovalModel = false, false
	if plan := planGate(in); plan.Step != stepHumanGate {
		t.Fatalf("no approval model: %+v", plan)
	}
	// Semantic high does nothing in approval mode.
	in.HasApprovalModel, in.SemanticAnswered, in.SemanticHigh = true, true, true
	if plan := planGate(in); plan.Step != stepAIJudge {
		t.Fatalf("approval mode ignores semantic high: %+v", plan)
	}
}

func TestSafeCommandsNeverReachAGate(t *testing.T) {
	for _, mode := range []string{mechanical.ModeAuto, mechanical.ModeApproval} {
		for _, c := range []mechanical.Classification{{Safety: mechanical.SafeAutoApprove}, {Safety: mechanical.Normal, Reason: "一般命令"}} {
			in := gateInput{Mode: mode, Classification: c, HasApprovalModel: true, SelfReflection: true}
			if plan := planGate(in); plan.Step != stepExecute || plan.Ledger != "none" {
				t.Fatalf("%s %v: %+v", mode, c.Safety, plan)
			}
		}
	}
}

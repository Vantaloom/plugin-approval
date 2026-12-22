package service

import (
	"encoding/json"
	"fmt"
	"hash/fnv"
	"strings"
	"sync"
)

// Appeals (legacy approval_appeal.go): after an approval-model refusal the agent may re-issue the same command with a
// `justification` argument; the judge re-decides with it as new evidence, at most maxCommandAppeals times. A human
// refusal can never be appealed. The ledger lives in memory per conversation (as in legacy).

type appealRecord struct {
	attempts      int
	lastVerdict   string
	lastReason    string
	humanRejected bool
}

const appealLedgerCap = 4096

type appealLedger struct {
	mu     sync.Mutex
	byKey  map[string]*appealRecord
	order  []string
	humans map[string]bool
}

func newAppealLedger() *appealLedger {
	return &appealLedger{byKey: map[string]*appealRecord{}, humans: map[string]bool{}}
}

func appealKey(conversationID, command string) string {
	h := fnv.New64a()
	_, _ = h.Write([]byte(strings.Join(strings.Fields(command), " ")))
	return conversationID + "\x00" + fmt.Sprintf("%016x", h.Sum64())
}

func (l *appealLedger) noteAIVerdict(conversationID, command, verdict, reason string) {
	if strings.TrimSpace(command) == "" {
		return
	}
	key := appealKey(conversationID, command)
	l.mu.Lock()
	defer l.mu.Unlock()
	rec := l.byKey[key]
	if rec == nil {
		rec = &appealRecord{}
		l.byKey[key] = rec
		l.order = append(l.order, key)
		for len(l.order) > appealLedgerCap {
			delete(l.byKey, l.order[0])
			l.order = l.order[1:]
		}
	}
	rec.attempts++
	rec.lastVerdict = verdict
	rec.lastReason = strings.TrimSpace(reason)
}

func (l *appealLedger) noteHumanRejection(conversationID, command string) {
	if strings.TrimSpace(command) == "" {
		return
	}
	key := appealKey(conversationID, command)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.humans[key] = true
	if rec := l.byKey[key]; rec != nil {
		rec.humanRejected = true
	}
}

func (l *appealLedger) lookup(conversationID, command string) appealRecord {
	key := appealKey(conversationID, command)
	l.mu.Lock()
	defer l.mu.Unlock()
	out := appealRecord{}
	if rec := l.byKey[key]; rec != nil {
		out = *rec
	}
	if l.humans[key] {
		out.humanRejected = true
	}
	return out
}

type appealStatus int

const (
	appealAbsent appealStatus = iota
	appealActive
	appealBlockedHuman
	appealBlockedExhausted
)

type approvalAppeal struct {
	Justification string
	PriorVerdict  string
	PriorReason   string
	Attempt       int
	Remaining     int
}

func (a approvalAppeal) active() bool { return strings.TrimSpace(a.Justification) != "" }

func (a approvalAppeal) render() string {
	if !a.active() {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n【主代理申诉（第 ")
	fmt.Fprintf(&b, "%d 次）】\n", a.Attempt)
	if strings.TrimSpace(a.PriorVerdict) != "" {
		fmt.Fprintf(&b, "上一次裁决：%s", a.PriorVerdict)
		if strings.TrimSpace(a.PriorReason) != "" {
			fmt.Fprintf(&b, " —— %s", a.PriorReason)
		}
		b.WriteString("\n")
	}
	b.WriteString("主代理的说明：" + strings.TrimSpace(a.Justification))
	return b.String()
}

func (l *appealLedger) evaluate(set Settings, conversationID, command, justification string) (appealStatus, approvalAppeal) {
	justification = strings.TrimSpace(justification)
	if justification == "" || !set.appealsEnabled() {
		return appealAbsent, approvalAppeal{}
	}
	rec := l.lookup(conversationID, command)
	if rec.humanRejected {
		return appealBlockedHuman, approvalAppeal{}
	}
	maxAppeals := set.maxAppeals()
	used := rec.attempts - 1
	if used < 0 {
		used = 0
	}
	if used >= maxAppeals {
		return appealBlockedExhausted, approvalAppeal{}
	}
	if len(justification) > 1200 {
		justification = justification[:1200] + "…"
	}
	return appealActive, approvalAppeal{
		Justification: justification,
		PriorVerdict:  rec.lastVerdict,
		PriorReason:   rec.lastReason,
		Attempt:       used + 1,
		Remaining:     maxAppeals - used - 1,
	}
}

func appealBlockedContent(status appealStatus) string {
	switch status {
	case appealBlockedHuman:
		return "[REFUSED] 用户本人拒绝过这条命令，申诉通道只对 AI 的判断有效。" +
			"不要再重发这条命令——请直接告诉用户你为什么需要它，由用户决定。"
	case appealBlockedExhausted:
		return "[REFUSED] 这条命令的申诉次数已用尽。请换一条实现路径，" +
			"或者停下来把你的理由讲给用户听，由用户决定是否放行。"
	}
	return ""
}

func (l *appealLedger) inviteLine(set Settings, conversationID, command string) string {
	if !set.appealsEnabled() || strings.TrimSpace(command) == "" {
		return ""
	}
	rec := l.lookup(conversationID, command)
	if rec.humanRejected {
		return ""
	}
	used := rec.attempts - 1
	if used < 0 {
		used = 0
	}
	remaining := set.maxAppeals() - used
	if remaining <= 0 {
		return ""
	}
	return fmt.Sprintf(
		"\n可申诉：若这一步确实是当前任务的必要环节，请**重新发起同一条命令**，"+
			"并在 justification 参数里用一两句话说明它为什么必要、影响范围是什么；"+
			"审批模型会带着你的说明重新裁决。（这条命令还可申诉 %d 次；"+
			"申诉推不翻硬性拒绝类别，也推不翻用户本人的决定。）", remaining)
}

// commandJustification reads the `justification` argument an appeal carries.
func commandJustification(arguments string) string {
	var args struct {
		Justification string `json:"justification"`
	}
	if json.Unmarshal([]byte(strings.TrimSpace(arguments)), &args) != nil {
		return ""
	}
	return strings.TrimSpace(args.Justification)
}

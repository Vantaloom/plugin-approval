package service

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	aav1 "vantaloom.dev/proto/gen/vantaloom/plugins/auto_approval/v1"
)

// recordStore keeps one line per decision in <data>/auto-approval/records/<conversation>.jsonl (legacy
// command-log.jsonl plus per-stage milliseconds, retries and the fallback flag). The gate only enqueues: a single
// writer goroutine appends, so a slow disk never holds a command. The latest line for a tool call wins.
type recordStore struct {
	dir   string
	queue chan recordOp
	done  chan struct{}
	// sendMu guards queue against sends after close (a decision or a deletion racing the plugin's shutdown).
	sendMu sync.RWMutex
	closed bool

	mu sync.Mutex
	// recent answers reads while (and right after) the writer catches up; bounded per conversation count.
	recent      map[string]map[string]*aav1.GateRecord
	recentOrder []string
}

// recordOp is one job for the writer: append a record, or drop a conversation's file (it was deleted). One writer
// does both in order, so records queued before a deletion are written and then removed with the file — never written
// back after it.
type recordOp struct {
	rec *aav1.GateRecord
	// forgetPath: remove this record file instead.
	forgetPath string
	done       chan struct{}
}

const (
	recordQueueSize        = 1024
	recentConversationsCap = 64
)

func openRecordStore(dir string) (*recordStore, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	rs := &recordStore{
		dir:    dir,
		queue:  make(chan recordOp, recordQueueSize),
		done:   make(chan struct{}),
		recent: map[string]map[string]*aav1.GateRecord{},
	}
	go rs.writer()
	return rs, nil
}

var safeFileName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,120}$`)

func (rs *recordStore) path(conversationID string) string {
	name := conversationID
	if !safeFileName.MatchString(name) || name == "." || name == ".." {
		sum := sha256.Sum256([]byte(conversationID))
		name = hex.EncodeToString(sum[:12])
	}
	return filepath.Join(rs.dir, name+".jsonl")
}

// put records one decision: visible to reads at once, on disk shortly after.
func (rs *recordStore) put(rec *aav1.GateRecord) {
	if rec == nil || rec.GetConversationId() == "" {
		return
	}
	rec = proto.CloneOf(rec)
	rs.mu.Lock()
	byCall := rs.recent[rec.GetConversationId()]
	if byCall == nil {
		byCall = map[string]*aav1.GateRecord{}
		rs.recent[rec.GetConversationId()] = byCall
		rs.recentOrder = append(rs.recentOrder, rec.GetConversationId())
		for len(rs.recentOrder) > recentConversationsCap {
			delete(rs.recent, rs.recentOrder[0])
			rs.recentOrder = rs.recentOrder[1:]
		}
	}
	byCall[rec.GetToolCallId()] = rec
	rs.mu.Unlock()
	rs.send(recordOp{rec: rec})
}

// send hands one job to the writer; false once the store is closed.
func (rs *recordStore) send(op recordOp) bool {
	rs.sendMu.RLock()
	defer rs.sendMu.RUnlock()
	if rs.closed {
		return false
	}
	rs.queue <- op
	return true
}

// forget drops a deleted conversation's records (memory at once, the file after what is already queued for it) and
// waits until the file is gone.
func (rs *recordStore) forget(conversationID string) {
	if conversationID == "" {
		return
	}
	rs.mu.Lock()
	delete(rs.recent, conversationID)
	rs.recentOrder = slices.DeleteFunc(rs.recentOrder, func(id string) bool { return id == conversationID })
	rs.mu.Unlock()
	rs.removeFile(rs.path(conversationID))
}

// removeFile removes one record file through the writer (after whatever is queued before it) and waits.
func (rs *recordStore) removeFile(path string) {
	done := make(chan struct{})
	if rs.send(recordOp{forgetPath: path, done: done}) {
		<-done
	}
}

func (rs *recordStore) writer() {
	defer close(rs.done)
	for op := range rs.queue {
		if op.forgetPath != "" {
			if err := os.Remove(op.forgetPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
				log.Printf("[auto-approval] remove records of deleted conversation: %v", err)
			}
			close(op.done)
			continue
		}
		if err := rs.append(op.rec); err != nil {
			log.Printf("[auto-approval] write record: %v", err)
			rs.markUnsaved(op.rec, err)
		}
	}
}

func (rs *recordStore) append(rec *aav1.GateRecord) error {
	line, err := protojson.Marshal(rec)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(rs.path(rec.GetConversationId()), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	_, err = f.Write(append(line, '\n'))
	return errors.Join(err, f.Close())
}

// markUnsaved says on the record itself that it did not reach the disk: it is readable only until the plugin restarts.
func (rs *recordStore) markUnsaved(rec *aav1.GateRecord, err error) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if rs.recent[rec.GetConversationId()][rec.GetToolCallId()] != rec {
		return // a later record of the same call took its place
	}
	marked := proto.CloneOf(rec)
	marked.Reason = strings.TrimPrefix(marked.GetReason()+"；这条审批记录没有存下来（"+err.Error()+"）", "；")
	rs.recent[rec.GetConversationId()][rec.GetToolCallId()] = marked
}

// close drains the queue (plugin shutdown).
func (rs *recordStore) close() {
	rs.sendMu.Lock()
	if !rs.closed {
		rs.closed = true
		close(rs.queue)
	}
	rs.sendMu.Unlock()
	<-rs.done
}

// readAll reads the conversation's file: the records it could read, and an error when the file or some lines could not
// be read. No file = no records.
func (rs *recordStore) readAll(conversationID string) ([]*aav1.GateRecord, error) {
	raw, err := os.ReadFile(rs.path(conversationID))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("审批记录读不出来：%w", err)
	}
	var out []*aav1.GateRecord
	damaged := 0
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		rec := &aav1.GateRecord{}
		if protojson.Unmarshal(line, rec) != nil {
			damaged++
			continue
		}
		out = append(out, rec)
	}
	if err := sc.Err(); err != nil {
		return out, fmt.Errorf("审批记录读不出来：%w", err)
	}
	if damaged > 0 {
		return out, fmt.Errorf("审批记录里有 %d 行损坏，读不出来", damaged)
	}
	return out, nil
}

// get is the call's record; nil without an error = there is none.
func (rs *recordStore) get(conversationID, toolCallID string) (*aav1.GateRecord, error) {
	rs.mu.Lock()
	if rec := rs.recent[conversationID][toolCallID]; rec != nil {
		rs.mu.Unlock()
		return proto.CloneOf(rec), nil
	}
	rs.mu.Unlock()
	all, err := rs.readAll(conversationID)
	var found *aav1.GateRecord
	for _, rec := range all {
		if rec.GetToolCallId() == toolCallID {
			found = rec
		}
	}
	if found != nil {
		return found, nil
	}
	return nil, err
}

// list returns the conversation's records, one per tool call (the latest line), in first-seen order; with an error, the
// ones that could be read.
func (rs *recordStore) list(conversationID string, limit int) ([]*aav1.GateRecord, error) {
	all, err := rs.readAll(conversationID)
	rs.mu.Lock()
	for _, rec := range rs.recent[conversationID] {
		all = append(all, proto.CloneOf(rec))
	}
	rs.mu.Unlock()
	index := map[string]int{}
	var out []*aav1.GateRecord
	for _, rec := range all {
		if i, ok := index[rec.GetToolCallId()]; ok {
			out[i] = rec
			continue
		}
		index[rec.GetToolCallId()] = len(out)
		out = append(out, rec)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].GetCreatedAtUnixMs() < out[j].GetCreatedAtUnixMs() })
	if limit > 0 && len(out) > limit {
		out = out[len(out)-limit:]
	}
	return out, err
}

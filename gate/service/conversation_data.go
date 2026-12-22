package service

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"connectrpc.com/connect"

	storagev1 "vantaloom.dev/proto/gen/vantaloom/storage/v1"
	"vantaloom.dev/proto/gen/vantaloom/storage/v1/storagev1connect"
	"vantaloom.dev/sdk/go/diskusage"
)

// A conversation's gate records go with it (L75 phase 2, R15): main.go follows the conversation store with
// sdk/go/convlife — deletions as they happen, and on each (re)connect the whole list, for deletions made while this
// plugin was not running. The storage page (L53) sees the same files through StorageUsage.

// recentlyWritten: a record file written this recently may belong to a conversation created after the list was read.
const recentlyWritten = time.Minute

// ForgetConversation drops one deleted conversation's records.
func (s *Service) ForgetConversation(_ context.Context, conversationID string) {
	s.records.forget(strings.TrimSpace(conversationID))
}

// DropDeletedConversations removes the record files of conversations not in the whole list of existing ones.
func (s *Service) DropDeletedConversations(_ context.Context, existing map[string]bool) {
	files, err := s.records.files()
	if err != nil {
		return
	}
	live := s.records.liveByFileName(existing)
	now := s.now()
	for _, f := range files {
		if _, ok := live[f.name]; ok || now.Sub(f.modTime) < recentlyWritten {
			continue
		}
		s.records.forgetFile(f)
	}
}

// recordFile is one conversation's record file.
type recordFile struct {
	name    string // the file name without .jsonl (the conversation id, or its hash)
	path    string
	modTime time.Time
}

func (rs *recordStore) files() ([]recordFile, error) {
	entries, err := os.ReadDir(rs.dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []recordFile
	for _, e := range entries {
		name, ok := strings.CutSuffix(e.Name(), ".jsonl")
		if e.IsDir() || !ok {
			continue
		}
		info, err := e.Info()
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return nil, err
		}
		out = append(out, recordFile{name: name, path: filepath.Join(rs.dir, e.Name()), modTime: info.ModTime()})
	}
	return out, nil
}

// liveByFileName maps record file names (as path() names them) to the live conversations.
func (rs *recordStore) liveByFileName(ids map[string]bool) map[string]string {
	out := make(map[string]string, len(ids))
	for id := range ids {
		if strings.TrimSpace(id) == "" {
			continue
		}
		name, _ := strings.CutSuffix(filepath.Base(rs.path(id)), ".jsonl")
		out[name] = id
	}
	return out
}

// forgetFile removes a record file whose conversation is gone (memory too, when the name is the conversation id).
func (rs *recordStore) forgetFile(f recordFile) {
	rs.mu.Lock()
	delete(rs.recent, f.name)
	rs.mu.Unlock()
	rs.removeFile(f.path)
}

// StorageUsage is the `storage.usage.auto-approval` provider (L53): per conversation its gate records, globally the
// settings. Cleaning re-checks right before deleting: a file of a conversation in the live list, or written in the
// last minute, stays.
type StorageUsage struct {
	storagev1connect.UnimplementedStorageUsageProviderServiceHandler
	svc *Service
}

func NewStorageUsage(svc *Service) *StorageUsage { return &StorageUsage{svc: svc} }

const (
	categoryGateRecords  = "gate-records"
	categoryGateSettings = "gate-settings"
)

func liveSet(ids []string) map[string]bool {
	out := make(map[string]bool, len(ids))
	for _, id := range ids {
		out[id] = true
	}
	return out
}

func (u *StorageUsage) ReportStorageUsage(_ context.Context, req *connect.Request[storagev1.ReportStorageUsageRequest]) (*connect.Response[storagev1.ReportStorageUsageResponse], error) {
	rs := u.svc.records
	files, err := rs.files()
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	live := rs.liveByFileName(liveSet(req.Msg.GetLiveConversationIds()))
	out := &storagev1.ReportStorageUsageResponse{OwnedTopLevel: []string{filepath.Base(filepath.Dir(rs.dir))}}
	now := u.svc.now()
	for _, f := range files {
		size, err := diskusage.OfOrEmpty(f.path)
		if err != nil {
			return nil, connect.NewError(connect.CodeInternal, err)
		}
		it := usageItem(categoryGateRecords, f.path, size)
		if id, ok := live[f.name]; ok {
			it.ConversationId = id
		} else {
			it.ConversationId = f.name
			it.Orphan = req.Msg.GetLiveKnown() && now.Sub(f.modTime) >= recentlyWritten
		}
		out.Items = append(out.Items, it)
	}
	settings := filepath.Join(filepath.Dir(rs.dir), "settings.json")
	if size, err := diskusage.OfOrEmpty(settings); err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	} else if size.Files > 0 {
		out.Items = append(out.Items, usageItem(categoryGateSettings, settings, size))
	}
	return connect.NewResponse(out), nil
}

func (u *StorageUsage) CleanStorageOrphans(_ context.Context, req *connect.Request[storagev1.CleanStorageOrphansRequest]) (*connect.Response[storagev1.CleanStorageOrphansResponse], error) {
	rs := u.svc.records
	files, err := rs.files()
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	live := rs.liveByFileName(liveSet(req.Msg.GetLiveConversationIds()))
	out := &storagev1.CleanStorageOrphansResponse{}
	now := u.svc.now()
	for _, f := range files {
		if _, ok := live[f.name]; ok || now.Sub(f.modTime) < recentlyWritten {
			continue
		}
		size, err := diskusage.OfOrEmpty(f.path)
		if err != nil {
			return nil, connect.NewError(connect.CodeInternal, err)
		}
		rs.forgetFile(f)
		if _, err := os.Stat(f.path); err == nil {
			return nil, connect.NewError(connect.CodeInternal, errors.New("could not remove "+f.path))
		}
		out.Removed++
		out.FreedBytes += size.Logical
	}
	return connect.NewResponse(out), nil
}

func usageItem(category, path string, size diskusage.Size) *storagev1.StorageUsageItem {
	return &storagev1.StorageUsageItem{
		Category: category, Path: path,
		LogicalBytes: size.Logical, AllocatedBytes: size.Allocated, Files: size.Files,
	}
}

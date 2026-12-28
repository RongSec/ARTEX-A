package server

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/db"
)

const maxTaskAssetRequestBytes = 512 << 10

func writeTaskAssetError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, db.ErrTaskAssetInvalid):
		writeErr(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, db.ErrTaskAssetTaskNotFound), errors.Is(err, db.ErrTaskAssetAssetNotFound):
		writeErr(w, http.StatusNotFound, err.Error())
	default:
		writeErr(w, http.StatusInternalServerError, err.Error())
	}
}

func taskAssetBrief(a *db.Asset) string {
	if a == nil {
		return ""
	}
	label := strings.TrimSpace(a.URL)
	if label == "" {
		label = strings.TrimSpace(a.Domain)
	}
	if label == "" {
		label = strings.TrimSpace(a.IP)
	}
	if label == "" {
		label = strings.TrimSpace(a.AppName)
	}
	if label == "" {
		label = strings.TrimSpace(a.RootDomain)
	}
	if label == "" {
		label = fmt.Sprintf("#%d", a.ID)
	}
	return fmt.Sprintf("%s %s", a.Type, label)
}

func taskAssetsBrief(as *db.AssetStore, ids []int64) string {
	if as == nil || len(ids) == 0 {
		return ""
	}
	assets, err := as.GetByIDs(ids)
	if err != nil {
		return ""
	}
	parts := make([]string, 0, len(assets))
	for _, a := range assets {
		if brief := taskAssetBrief(a); brief != "" {
			parts = append(parts, brief)
		}
	}
	return strings.Join(parts, ", ")
}

func (s *Server) attachTaskAssets(w http.ResponseWriter, r *http.Request) {
	task, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxTaskAssetRequestBytes)
	var request struct {
		AssetIDs      []int64            `json:"asset_ids"`
		SourceSummary string             `json:"source_summary"`
		Scope         companyScopeInputs `json:"scope"`
	}
	if err := decode(r, &request); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, "请求正文过大")
		} else {
			writeErr(w, http.StatusBadRequest, err.Error())
		}
		return
	}
	request.SourceSummary = strings.TrimSpace(request.SourceSummary)
	taskID, _ := parseTaskID(task.ID)
	if request.Scope != nil && len(request.AssetIDs) > 0 {
		writeErr(w, http.StatusBadRequest, "scope 与 asset_ids 不能同时提交")
		return
	}
	if request.Scope != nil {
		mutation, err := s.m.Assets().RegisterTaskAssetScopes(taskID, request.Scope)
		if err != nil {
			writeTaskAssetError(w, err)
			return
		}
		summary := request.SourceSummary
		if summary == "" {
			summary = fmt.Sprintf("人工按范围添加测试资产（新增范围 %d，新增/关联资产 %d）", mutation.ScopesAdded, mutation.AssetsLinked)
		}
		task.NotifyScopeChange("scope_added", summary)
		task.NotifyAssetChange("asset_added", summary)
		s.refreshTaskAssetResolutionsAsync(taskID)
		writeJSON(w, http.StatusOK, mutation)
		return
	}
	brief := taskAssetsBrief(s.m.Assets(), request.AssetIDs)
	mutation, err := s.m.Assets().AttachAssetsToTask(taskID, request.AssetIDs, request.SourceSummary)
	if err != nil {
		writeTaskAssetError(w, err)
		return
	}
	if brief == "" {
		brief = fmt.Sprintf("%d 项测试资产", len(request.AssetIDs))
	}
	task.NotifyAssetChange("asset_added", brief)
	s.refreshTaskAssetResolutionsAsync(taskID)
	writeJSON(w, http.StatusOK, mutation)
}

func (s *Server) detachTaskAsset(w http.ResponseWriter, r *http.Request) {
	task, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	assetID, ok := pathInt(r, "assetID")
	if !ok {
		writeErr(w, http.StatusBadRequest, "bad asset id")
		return
	}
	taskID, _ := parseTaskID(task.ID)
	brief := taskAssetsBrief(s.m.Assets(), []int64{assetID})
	detached, err := s.m.Assets().DetachAssetFromTask(taskID, assetID)
	if err != nil {
		writeTaskAssetError(w, err)
		return
	}
	if !detached {
		writeErr(w, http.StatusNotFound, "asset is not associated with this task")
		return
	}
	if brief == "" {
		brief = fmt.Sprintf("资产 #%d", assetID)
	}
	task.NotifyAssetChange("asset_removed", brief)
	writeJSON(w, http.StatusOK, map[string]any{"detached": assetID})
}

func (s *Server) taskIntentAssets(w http.ResponseWriter, r *http.Request) {
	task, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	taskID, _ := parseTaskID(task.ID)
	assets, err := s.m.Assets().IntentAssets(taskID)
	if err != nil {
		writeTaskAssetError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"assets": assets})
}

package server

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

const (
	maxTaskNameRunes           = 200
	maxTaskMetadataRequestSize = 16 << 10
)

// updateTaskMetadata changes list-only task metadata. It intentionally does not
// touch lifecycle state, scheduling, or the task's immutable description/goal.
func (s *Server) updateTaskMetadata(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("id")
	running, ok := s.m.Task(taskID)
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxTaskMetadataRequestSize)
	var request struct {
		Name   *string `json:"name"`
		Pinned *bool   `json:"pinned"`
		// ReaderVisible 是任务级【阅读者可视性】覆盖；单独传它不影响 name/pinned。
		ReaderVisible *bool `json:"reader_visible"`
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
	if request.Name == nil && request.Pinned == nil && request.ReaderVisible == nil {
		writeErr(w, http.StatusBadRequest, "至少需要提供 name、pinned 或 reader_visible")
		return
	}
	if request.Name != nil {
		name := strings.TrimSpace(*request.Name)
		if name == "" {
			writeErr(w, http.StatusBadRequest, "任务名称不能为空")
			return
		}
		if utf8.RuneCountInString(name) > maxTaskNameRunes {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("任务名称最多 %d 个字符", maxTaskNameRunes))
			return
		}
		request.Name = &name
	}
	// 可视性单独写：项目开关会级联改它，任务级再覆盖就是「这个任务例外」。
	// 走 Manager 而不是直接写 pg——taskDTO 读的是内存 lifecycle 快照
	// （见 manager.SetTaskReaderVisible）。
	var task *Task
	var err error
	if request.ReaderVisible != nil {
		task, err = s.m.SetTaskReaderVisible(running.ID, *request.ReaderVisible)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		// 任务级可视性是索引候选过滤的硬闸：切换后必须立刻作废内存索引，
		// 否则 15 秒 TTL 内仍可能把刚隐藏的任务当成候选写进关联表。
		s.invalidateTaskMatchIndex()
	}
	if request.Name != nil || request.Pinned != nil {
		task, err = s.m.UpdateTaskMetadata(taskID, db.TaskPatch{Name: request.Name, Pinned: request.Pinned})
	} else if task == nil {
		task, _ = s.m.Task(taskID)
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if task == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	writeJSON(w, http.StatusOK, taskDTO(task, s.resolvedTaskStatus(task)))
}

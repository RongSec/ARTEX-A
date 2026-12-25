package server

// T06 批量下发：POST /api/projects/{id}/batch-tasks。
//
// 拆行（handler 层）→ 逐行走现成建任务内部逻辑（CreateTaskWithOptions 带
// ProjectID）→ 建后**不调 launchTask**，改 EnqueueTask(bootstrap) 落
// queued=true + queue_mode='bootstrap'，任务停在原生队列里；放行由
// reconcileConcurrency 统一负责（项目并发额度在它内部按项目判）。
//
// V17 之前这里写的是 queue_mode='project_batch' + 独立 dispatcher 认领，等于
// 另起一条调度轨道——两套口径对不上（任务在跑、DB status 还是 created，
// 阅读者因此瞎了一阵）。现在批量任务就是普通任务，只有一条准入路径。

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// splitBatchTargets 把 textarea 文本拆成目标行。语义已升级为 ParseTargets
// （V12-TARGET）：除空行/重复外，还剔除非法的域名/IP/URL，并返回 invalid 供
// 前端核对。前端「解析」按钮用同一套规则做即时预览。
func splitBatchTargets(text string) (targets, skipped, invalid []string) {
	r := ParseTargets(text)
	return r.Targets, r.Duplicate, r.Invalid
}

// batchCreateReq 是批量下发入参。common 继承原版建任务参数面（对照
// createTaskReq 的子集：不做 source/company/intercept_rules 这类单任务语义）。
type batchCreateReq struct {
	Targets string `json:"targets"` // 一行一目标
	// NoLaunch 仅创建不执行（2026-12-10）：任务建成「待发车」，不 EnqueueTask，
	// 由用户在任务列表点闪电启动。与单任务创建的 no_launch 语义一致。
	NoLaunch    bool `json:"no_launch,omitempty"`
	Concurrency *int `json:"concurrency,omitempty"`
	Common      struct {
		NamePrefix   string `json:"name_prefix,omitempty"`
		DescTemplate string `json:"desc_template,omitempty"` // 含 {target} 占位；空=「目标：{target}」
		// TemplateID 指定任务模板：模板若已预拆解（goals 非空），建任务时直接种
		// goal 节点、task.goal 用模板的目标全文，第 0 轮只登记范围。
		TemplateID           *int64  `json:"template_id,omitempty"`
		CategoryID           *int64  `json:"category_id,omitempty"`
		LLMProfileIDs        []int64 `json:"llm_profile_ids,omitempty"`
		TimeoutSeconds       int     `json:"timeout_seconds,omitempty"`
		PlanHeartbeatSeconds int     `json:"plan_heartbeat_seconds,omitempty"`
		SeedFirstIntent      *bool   `json:"seed_first_intent,omitempty"`
		CoverageEnabled      *bool   `json:"coverage_enabled,omitempty"`
		// Credentials 是本批任务要用的凭据池。每条可带 target 指定适用目标，
		// 留空=全部目标；落库到目标资产的 auth（agent 用 list_assets 可读）。
		Credentials []TaskCredentialInput `json:"credentials,omitempty"`
		// Constraints 本批任务的操作约束（创建表单里录入/解析的）。
		// 项目级约束另行从 project_constraints 复制，两者在任务内去重。
		Constraints []db.ConstraintInput `json:"constraints,omitempty"`
	} `json:"common"`
}

// projectsBatchTasks 拆行建 N 任务、全部落 queued 不即跑。
// 返回 201 {created:[id...], skipped:[line...], project_id, concurrency}。
func (s *Server) projectsBatchTasks(w http.ResponseWriter, r *http.Request) {
	pid, ok := projectIDParam(w, r)
	if !ok {
		return
	}
	proj, err := s.m.PG().GetProject(pid)
	if errors.Is(err, db.ErrProjectNotFound) {
		writeErr(w, 404, "项目不存在")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if proj.Status != "active" {
		if proj.Status == "paused" {
			writeErr(w, 400, "项目已暂停，不能下发新任务（先在项目页点「继续」）")
			return
		}
		writeErr(w, 400, "项目已归档，不能批量下发（先恢复为 active）")
		return
	}
	var req batchCreateReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	targets, skipped, invalid := splitBatchTargets(req.Targets)
	if len(targets) == 0 {
		writeErr(w, 400, "targets 为空（一行一个目标）")
		return
	}
	if len(req.Common.LLMProfileIDs) > 0 {
		if err := s.validateTaskProfileIDs(req.Common.LLMProfileIDs); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	// 分类整体前置校验（现成 GetTaskCategory）：不挡的话每一行都会以同一个
	// 错误失败，批量整批 400 比逐行 500 个例友好。
	if req.Common.CategoryID != nil {
		if *req.Common.CategoryID <= 0 {
			writeErr(w, 400, "任务分类无效")
			return
		}
		c, err := s.m.PG().GetTaskCategory(*req.Common.CategoryID)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if c == nil {
			writeErr(w, 400, "任务分类不存在或无效")
			return
		}
	}
	// 凭据整批前置校验：人工录入的少量数据，错了当场 400，不像目标那样静默剔除。
	creds, err := normalizeTaskCredentials(req.Common.Credentials)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	descTmpl := strings.TrimSpace(req.Common.DescTemplate)
	if descTmpl == "" {
		descTmpl = "目标：{target}"
	}
	var tpl *db.TaskTemplate
	if req.Common.TemplateID != nil && *req.Common.TemplateID > 0 {
		if t, err := s.m.PG().GetTaskTemplate(*req.Common.TemplateID); err == nil {
			tpl = t
		}
	}
	// concurrency 若随请求带上：先落项目行再调度（Step 读到的是最新额度）。
	concurrency := proj.Concurrency
	if req.Concurrency != nil {
		p, err := s.m.PG().UpdateProject(pid, db.UpdateProjectPatch{Concurrency: req.Concurrency})
		if err != nil {
			writeErr(w, 400, "concurrency 无效: "+err.Error())
			return
		}
		concurrency = p.Concurrency
	}

	created := make([]string, 0, len(targets))
	var failed []string
	sandboxEnabled := proj.SandboxEnabled
	wallClockEnabled := proj.WallClockEnabled
	hp := s.loadHoneypotPolicy()
	// r44 起创建/项目表单不再暴露过时的 honeypot_mode：新批量任务固定 off，沙箱/墙钟仍按项目开关。
	mode, sandboxEnabled, timeout := resolveTaskSecuritySettings(hp, "off", &sandboxEnabled, &wallClockEnabled, req.Common.TimeoutSeconds)
	for _, target := range targets {
		desc := strings.TrimSpace(strings.ReplaceAll(descTmpl, "{target}", target))
		if tpl != nil && strings.TrimSpace(tpl.PlannerGoal) != "" {
			// 目标全文已带全部要求，描述再放一句「目标：xxx」纯属重复。
			desc = ""
		}
		// 任务名：没给前缀时直接用目标本身（URL/IP/CIDR）——这是最能代表资产
		// 的默认名，树状列表里一眼能认出是哪台机器；给了前缀才拼前缀。
		name := target
		if prefix := strings.TrimSpace(req.Common.NamePrefix); prefix != "" {
			name = prefix + target
		}
		// 目标来源优先级：模板（显式选了）> 项目解析产物 > 资产本身。
		goal := target
		var goalSpecs []db.TemplateGoal
		goalOrigin := "template"
		if tpl != nil {
			if strings.TrimSpace(tpl.PlannerGoal) != "" {
				goal = strings.TrimSpace(strings.ReplaceAll(tpl.PlannerGoal, "{target}", target))
			}
			goalSpecs = tpl.Goals
		} else if strings.TrimSpace(proj.PlannerGoal) != "" {
			goal = strings.TrimSpace(strings.ReplaceAll(proj.PlannerGoal, "{target}", target))
			goalSpecs = proj.Goals
			goalOrigin = "project"
		}
		if len(goalSpecs) > 0 || (goal != target && strings.TrimSpace(desc) == "") {
			// 有目标全文时描述留空，避免「目标：xxx」与全文重复。
			desc = ""
		}
		t, err := s.m.CreateTaskWithOptions(desc, goal, db.TaskCreateOptions{
			Name:                 name,
			CategoryID:           req.Common.CategoryID,
			LLMProfileIDs:        req.Common.LLMProfileIDs,
			TimeoutSeconds:       timeout,
			PlanHeartbeatSeconds: req.Common.PlanHeartbeatSeconds,
			CoverageEnabled:      req.Common.CoverageEnabled,
			ScopeEnforce:         boolPtr(proj.ScopeEnforce),
			ProjectID:            &pid, // 创建时直接挂项目（存在性已在 opts 校验里挡过）
			HoneypotMode:         mode, SandboxEnabled: &sandboxEnabled,
		})
		if err != nil {
			// 单行失败不中断整批（分类不存在等已在前面整体校验过，这里失败
			// 基本只剩 DB 层个例）；记进 failed 供前端回显。
			failed = append(failed, target)
			continue
		}
		// 批量下发的 target 是结构化的一行一条：原样登记成测试资产（URL 不被
		// 解析成 IP）；本批凭据按 target 匹配后写进该资产的 auth。不调 launchTask。
		s.seedTargetAsset(t, target, authItemsFor(creds, target))
		seedGoalSpecs(t, goalSpecs, target, goalOrigin)
		// 项目级约束 + 本批约束：项目约束是「项目默认边界」，每个任务继承一份；
		// 之后任务里单独增删不回写项目。两批都按 kind+text 去重。
		if _, err := s.m.PG().CopyProjectConstraintsToTask(pid, t.ExpID); err != nil {
			log.Printf("[batch] 复制项目约束失败 project=%d task=#%s: %v", pid, t.ID, err)
		}
		if _, err := s.m.PG().InsertTaskConstraints(t.ExpID, req.Common.Constraints); err != nil {
			log.Printf("[batch] 写入本批约束失败 task=#%s: %v", t.ID, err)
		}
		if req.Common.SeedFirstIntent != nil && *req.Common.SeedFirstIntent {
			s.seedFirstIntent(t)
		}
		if req.NoLaunch {
			// 仅创建不执行：落暂停=待发车，不入队（FirstRunAt 保持 0）。
			if err := s.m.ApplyTaskPause(t.ID); err != nil {
				log.Printf("[batch] 待发车落暂停失败 task=#%s: %v", t.ID, err)
			}
			created = append(created, t.ID)
			continue
		}
		// V17：批量任务就是普通任务，入队走原生 EnqueueTask（bootstrap=首轮拆解），
		// 放行交给 reconcileConcurrency（它在项目额度内按 FIFO 补位）。
		if err := s.m.EnqueueTask(t.ID, "bootstrap"); err != nil {
			failed = append(failed, target)
			continue
		}
		created = append(created, t.ID)
	}
	if len(created) == 0 {
		writeErr(w, 500, fmt.Sprintf("全部 %d 行创建失败", len(targets)))
		return
	}
	// 小项 X：批量任务建队列时回调已随 taskFromPG 绑定（创建即挂项目），seed 与
	// 首波图事件本会实时进投影；这里仍补一次后台异步重建兜底——建队列瞬间若
	// 投影通道恰满（事件被 drop），本次重建把 seed 产物一次性补齐，用户进大图
	// tab 永远不用手动点重建。同项目一次即可（pid 恒定），fire-and-forget 不占
	// 请求时延。
	s.scheduleProjectRebuild([]int64{pid})
	out := map[string]any{
		"created":     created,
		"skipped":     skipped,
		"project_id":  pid,
		"concurrency": concurrency,
	}
	if invalid != nil {
		out["invalid"] = invalid
	}
	if failed != nil {
		out["failed"] = failed
	}
	writeJSON(w, http.StatusCreated, out)
}

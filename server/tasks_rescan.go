package server

import (
	"log"
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// rescanTask 是「重新检测」：以原任务为模板再跑一次完整的测试流程。
//
// 归因是硬要求：新任务的 source_task_ids 指向原任务，页面上能顺着来源任务找到
// 上一轮结论；资产、约束、拦截规则、模型链、超时全部继承，唯一不同的是它是一张
// 全新的图——不共享原任务的探索状态，避免把上一轮的结论当成自己跑出来的。
//
// 刻意不做的事：不预置种子意图、不复制原任务的 findings/goals。该走的规划、拆解、
// 验证一步不少；否则「重新检测」会退化成「照抄上一轮结论」。
func (s *Server) rescanTask(w http.ResponseWriter, r *http.Request) {
	origID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || origID <= 0 {
		writeErr(w, 400, "非法任务 id")
		return
	}
	orig, ok := s.m.Task(strconv.FormatInt(origID, 10))
	if !ok {
		writeErr(w, 404, "任务不存在")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, 503, "database unavailable")
		return
	}

	// 继承「测试资产」：只取创建时登记 + 人工维护的那一份（declared），
	// agent 扫到的情报不属于授权边界，不该被带进新一轮。
	assets, _, aerr := as.QueryDeclaredTaskAssets(origID, "", 500, 0)
	if aerr != nil {
		writeErr(w, 500, "读取测试资产失败: "+aerr.Error())
		return
	}
	targets := make([]string, 0, len(assets))
	creds := make([]TaskCredentialInput, 0, len(assets))
	for _, a := range assets {
		v := assetSeedValue(a)
		if strings.TrimSpace(v) == "" {
			continue
		}
		targets = append(targets, v)
		if len(a.Auth) > 0 {
			first := a.Auth[0]
			creds = append(creds, TaskCredentialInput{
				Target:      v,
				Type:        "password",
				Username:    strOf(first["username"]),
				Password:    strOf(first["password"]),
				Token:       strOf(first["token"]),
				Description: strOf(first["description"]),
			})
		}
	}

	// 任务级拦截规则（block/allow）要一起继承：不继承等于新一轮可以打上一轮明令
	// 禁止的资产，红线会随「重新检测」丢掉。
	var rules []taskInterceptRuleReq
	if list, rerr := as.ListTaskInterceptRules(origID); rerr == nil {
		for _, rule := range list {
			action := rule.Action
			if action == "" {
				action = "block"
			}
			rules = append(rules, taskInterceptRuleReq{
				Enabled: rule.Enabled, Action: action, Kind: rule.Kind, Pattern: rule.Pattern, Note: rule.Note,
			})
		}
	}
	intercept, err := buildTaskInterceptRules(rules)
	if err != nil {
		log.Printf("[rescan] task %d 拦截规则继承失败（继续）: %v", origID, err)
		intercept = nil
	}

	name := strings.TrimSpace(orig.Name)
	if name == "" {
		name = "任务 " + orig.ID
	}
	name += "（重新检测）"
	opts := db.TaskCreateOptions{
		Name:                 name,
		CategoryID:           orig.CategoryID,
		ProjectID:            orig.ProjectID,
		SourceTaskIDs:        []int64{origID},
		CompanyIDs:           orig.CompanyIDs,
		LLMProfileIDs:        orig.LLMProfileIDs,
		TimeoutSeconds:       orig.TimeoutSeconds,
		PlanHeartbeatSeconds: orig.PlanHeartbeatSeconds,
		CoverageEnabled:      &orig.CoverageEnabled,
		InterceptRules:       intercept,
	}
	nt, err := s.m.CreateTaskWithOptions(orig.Description, orig.Goal, opts)
	if err != nil {
		writeErr(w, 500, "创建重新检测任务失败: "+err.Error())
		return
	}
	// 项目级约束随项目带过来（任务级额外约束没有公开读接口，先只继承项目约束）。
	if orig.ProjectID != nil {
		if _, err := s.m.PG().CopyProjectConstraintsToTask(*orig.ProjectID, nt.ExpID); err != nil {
			log.Printf("[rescan] task %s 复制项目约束失败: %v", nt.ID, err)
		}
	}
	// 走和正常建任务完全一样的启动序列：seed 资产 → 准入 → 拆解 → 规划。
	s.launchTaskWithCredentials(nt, orig.Description+" "+orig.Goal, false, creds, targets)

	log.Printf("[rescan] task %d → 新任务 %s（来源任务已登记，资产 %d 条，拦截规则 %d 条）",
		origID, nt.ID, len(targets), len(rules))
	writeJSON(w, http.StatusCreated, taskDTO(nt, s.resolvedTaskStatus(nt)))
}

// strOf 从 map[string]any 里安全取字符串（auth 条目是 JSON 解开来的，可能是 nil）。
func strOf(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

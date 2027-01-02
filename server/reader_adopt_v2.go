package server

// 阅读者采纳（新链路）：一次采纳可带多個「接口 × 打法」的 play，每个 play
// 写一条独立可消费 hint（kind=hint，带 hint_key 幂等），不再打包成一条。
// 规划者每轮逐条消费（complete_hint），指向哪个接口、哪种打法一眼可见。

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"strings"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func readerPlayHintKey(sourceTaskID int64, targetInterface, play string) string {
	raw := fmt.Sprintf("%d|%s|%s", sourceTaskID, strings.ToLower(strings.TrimSpace(targetInterface)), strings.ToLower(strings.TrimSpace(play)))
	sum := sha1.Sum([]byte(raw))
	return "rh_" + hex.EncodeToString(sum[:6])
}

func (s *Server) toolAdoptRelatedTask() actool.CoreTool {
	playSchema := objSchema(map[string]any{
		"target_interface": strParam("目标接口，method+path，如 GET /api/order/{id}（不含 host/IP/端口）"),
		"play":             strParam("打法名称，如 越权遍历 / 批量导出 / SQL注入（同一接口多种打法各一条）"),
		"rationale":        strParam("为什么可迁移：引用两边读到的事实/发现/接口依据，不能只写键相同"),
		"steps":            map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "2-4 条参考步骤（只写测试方法，不含 host/凭据）"},
		"outcome":          strParam("可能结果/影响（可选）"),
		"verified":         map[string]any{"type": "boolean", "description": "来源任务是否已验证这种打法"},
		"node_ids":         map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "支撑该打法的事实/发现节点 id（来源任务里真实出现过的）"},
	}, "target_interface", "play", "rationale")
	return wrTool("adopt_related_task",
		"阅读者专用：读完两边有界证据视图后判定相关（同一攻击面/可复用利用链/可迁移打法）时调用。"+
			"记 decision=adopted，并按【一个接口 × 一种打法】写多条独立可消费 hint（plays 数组；每个 play 一条 hint，带来源任务/相关性分/接口/打法/依据/参考步骤/可下钻节点），唤醒发起方规划者。"+
			"提示只给可借鉴方向与测试方法，不写 host/IP/凭据/整图；细节由规划者/执行者用 ask_reader 下钻。必须给 relevance_score（同项目≥75 / 跨项目≥85 服务端硬校验）与 plays（或 chains 派生）。"+
			"同一对任务的同一接口+打法重复采纳幂等（hint_key 去重，不重复写）；新证据/新打法可再次采纳并只补写新提示。无关候选请用 dismiss_related_task。",
		objSchema(map[string]any{
			"task_id":         strParam("发起方任务 id：本轮图变更消息里的 task_id"),
			"related_task_id": strParam("被勾连任务 id：情报来源任务"),
			"reason":          strParam("判定相关的理由：写清读到了什么、追溯了哪些事实节点，不能只写键相同"),
			"relevance_score": map[string]any{"type": "integer", "description": "必填：读完有界视图后的相关性评分 1-100（采纳门槛：同项目≥75、跨项目≥85）"},
			"plays": map[string]any{"type": "array", "items": playSchema,
				"description": "逐接口/逐打法的可借鉴点（最多 8 条）；每条写一条独立 hint，不要把多接口/多打法打包"},
			"chains": map[string]any{"type": "array", "description": "可选：利用链摘要（最多 6 条）；plays 为空时每条 chain 派生一条 hint", "items": objSchema(map[string]any{
				"entry":    strParam("入口，如 GET /api/sso/userinfo"),
				"steps":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "中间结论，2-4 条短句"},
				"outcome":  strParam("终点/影响"),
				"verified": map[string]any{"type": "boolean", "description": "对方任务里是否已验证"},
				"node_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "出处节点 id"},
			})},
			"matched": map[string]any{"type": "array", "items": objSchema(map[string]any{
				"kind":  strParam("endpoint/credential/component/asset/vuln"),
				"key":   strParam("归一化键"),
				"value": strParam("人类可读原文"),
			}), "description": "可选：本次采纳依据的命中明细（缺省沿用候选阶段命中）"},
		}, "task_id", "related_task_id", "reason", "relevance_score"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TaskID         json.RawMessage   `json:"task_id"`
				RelatedTaskID  json.RawMessage   `json:"related_task_id"`
				Reason         string            `json:"reason"`
				RelevanceScore int               `json:"relevance_score"`
				Plays          []readerJudgePlay `json:"plays"`
				Hints          []readerJudgePlay `json:"hints"` // 兼容别名
				Chains         []db.ReaderChain  `json:"chains"`
				Matched        []readerLinkHit   `json:"matched"`
			}
			_ = json.Unmarshal(in, &a)
			taskID, tctx, err := s.taskIntelLinkTarget(ctx, a.TaskID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			relatedID := parseProfileID(a.RelatedTaskID)
			if relatedID <= 0 || relatedID == taskID {
				return actool.Errorf("related_task_id 无效（必须是被勾连任务，不能等于 task_id）"), nil
			}
			reason := strings.TrimSpace(a.Reason)
			if reason == "" {
				return actool.Errorf("reason 必填：写清读到了什么、追溯了哪些事实节点"), nil
			}
			score := a.RelevanceScore
			if score <= 0 {
				return actool.Errorf("必须给 relevance_score（1-100）：读完有界视图后的相关性评分；低于门槛请 dismiss_related_task"), nil
			}
			if score > 100 {
				score = 100
			}
			threshold := readerThresholdCrossProject
			if rt0, e0 := s.m.pg.GetTask(relatedID); e0 == nil && rt0 != nil && rt0.ProjectID != nil &&
				tctx.ProjectID > 0 && *rt0.ProjectID == tctx.ProjectID {
				threshold = readerThresholdSameProject
			}
			if score < threshold {
				return actool.Errorf(fmt.Sprintf("relevance_score=%d 低于采纳门槛 %d（同项目≥%d、跨项目≥%d）：不要 adopt，请用 dismiss_related_task 并写明缺什么证据",
					score, threshold, readerThresholdSameProject, readerThresholdCrossProject)), nil
			}
			plays := append([]readerJudgePlay{}, a.Plays...)
			plays = append(plays, a.Hints...)
			// 兼容旧调用：只有 chains 时每条 chain 派生一个 play（仍逐接口挂 hint）。
			if len(plays) == 0 {
				for _, c := range a.Chains {
					pl := readerJudgePlay{
						TargetInterface: c.Entry, Play: "迁移验证",
						Rationale: strings.TrimSpace(c.Outcome), Steps: c.Steps, Outcome: c.Outcome,
						Verified: c.Verified, NodeIDs: c.NodeIDs,
					}
					if pl.Rationale == "" {
						pl.Rationale = reason
					}
					plays = append(plays, pl)
				}
			}
			if len(plays) == 0 {
				return actool.Errorf("plays 必填：至少 1 条「接口 × 打法」（或给 chains），不要只写接口名或把多个打法打包成一条"), nil
			}
			plays = normalizeJudgePlays(plays, 8)
			if len(plays) == 0 {
				return actool.Errorf("plays 格式不合规：target_interface 必须是 method+path（如 GET /api/order/{id}），play/rationale 非空；每条 play 对应一个接口上的一种打法"), nil
			}
			for i := range plays {
				if strings.TrimSpace(plays[i].Rationale) == "" {
					plays[i].Rationale = reason
				}
			}
			chains := normalizeJudgeChains(a.Chains, 6)
			if len(chains) == 0 {
				for _, pl := range plays {
					chains = append(chains, db.ReaderChain{Entry: pl.TargetInterface, Steps: pl.Steps,
						Outcome: pl.Outcome, Verified: pl.Verified, NodeIDs: pl.NodeIDs})
				}
			}
			chainRaw, _ := json.Marshal(chains)
			rt, err := s.m.pg.GetTask(relatedID)
			if err != nil || rt == nil {
				return actool.Errorf(fmt.Sprintf("被勾连任务不存在: %d", relatedID)), nil
			}
			rctx, err := s.m.pg.TaskInsightContext(ctx, relatedID)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("读取被勾连任务上下文失败: %v", err)), nil
			}
			prev, err := s.m.pg.TaskIntelLinkFor(ctx, taskID, relatedID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			matched := a.Matched
			if prev != nil && len(prev.Matched) > 0 {
				matched = nil
				_ = json.Unmarshal(prev.Matched, &matched)
			}
			if len(matched) == 0 {
				matched = s.intelHitsForTask(ctx, relatedID, readerLinkHintMaxRows)
			}
			raw, _ := json.Marshal(matched)
			// 证据签名沿用候选阶段写入的值；没有则用当前命中稳定算一份，保证 dismissed/adopted
			// 记录能与后续新证据区分。
			evidenceSig := ""
			if prev != nil {
				evidenceSig = strings.TrimSpace(prev.EvidenceSig)
				if evidenceSig == "" {
					var oldHits []readerLinkHit
					_ = json.Unmarshal(prev.Matched, &oldHits)
					if len(oldHits) == 0 {
						oldHits = matched
					}
					evidenceSig = readerEvidenceSignature(oldHits)
				}
			} else {
				evidenceSig = readerEvidenceSignature(matched)
			}
			var oldHintIDs []int64
			if prev != nil && len(prev.HintIDs) > 0 {
				_ = json.Unmarshal(prev.HintIDs, &oldHintIDs)
			}
			linkID, err := s.m.pg.SaveTaskIntelLink(ctx, db.TaskIntelLink{
				ProjectID: tctx.ProjectID, TaskID: taskID, RelatedTaskID: relatedID,
				Decision: "adopted", Reason: reason, Matched: raw, DecidedBy: readerLinkDecidedBy,
				RelevanceScore: score, RelevanceStrength: "strong", Chains: chainRaw,
				EvidenceSig: evidenceSig, JudgedSig: evidenceSig,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			foreignHosts := s.foreignAssetHostsForTask(ctx, relatedID)
			if _, ferr := s.m.pg.RecordTaskForeignAssets(ctx, taskID, relatedID, foreignHosts); ferr != nil {
				log.Printf("[reader] 记录任务#%d 的外部资产失败（source=#%d）: %v", taskID, relatedID, ferr)
			}
			srcName := strings.TrimSpace(rt.Name)
			if srcName == "" {
				srcName = strings.TrimSpace(rt.Description)
			}
			var hintIDs []int64
			hintIDs = append(hintIDs, oldHintIDs...)
			seenHint := map[int64]bool{}
			for _, id := range hintIDs {
				seenHint[id] = true
			}
			created, skipped, failed := 0, 0, 0
			var failNotes []string
			for _, pl := range plays {
				key := readerPlayHintKey(relatedID, pl.TargetInterface, pl.Play)
				existingID, _ := s.m.pg.FindHintNodeByKey(ctx, taskID, key)
				if existingID > 0 {
					skipped++
					if !seenHint[existingID] {
						seenHint[existingID] = true
						hintIDs = append(hintIDs, existingID)
					}
					continue
				}
				drill := s.validReaderNodeIDs(ctx, relatedID, pl.NodeIDs, 4)
				if len(drill) == 0 {
					drill = s.validReaderNodeIDs(ctx, relatedID, s.drillNodeIDs(ctx, relatedID, chains, 4), 4)
				}
				// 自测证据只取当前目标接口。
				selfHits := s.selfOverlapEvidence(ctx, taskID, []string{pl.TargetInterface}, 2)
				hintID, herr := s.writeReaderAdoptHint(ctx, taskID, readerAdoptHint{
					SourceTaskID: relatedID, SourceTaskName: srcName,
					SourceProjectID: rctx.ProjectID, SourceProjectName: rctx.ProjectName,
					Strength: "strong", Score: score, Overlap: []string{pl.TargetInterface},
					Chains: chains, DrillNodes: drill, SelfHits: selfHits,
					ForeignHosts: foreignHosts, LinkID: linkID,
					TargetInterface: pl.TargetInterface, Play: pl.Play, Rationale: pl.Rationale,
					Steps: pl.Steps, Outcome: pl.Outcome, Verified: pl.Verified, HintKey: key,
				})
				if herr != nil {
					failed++
					if len(failNotes) < 3 {
						failNotes = append(failNotes, herr.Error())
					}
					continue
				}
				created++
				seenHint[hintID] = true
				hintIDs = append(hintIDs, hintID)
			}
			// 回写 hint_ids 账本（去重、保序）。
			hintJSON, _ := json.Marshal(hintIDs)
			_, _ = s.m.pg.SaveTaskIntelLink(ctx, db.TaskIntelLink{
				ProjectID: tctx.ProjectID, TaskID: taskID, RelatedTaskID: relatedID,
				Decision: "adopted", Reason: reason, Matched: raw, DecidedBy: readerLinkDecidedBy,
				RelevanceScore: score, RelevanceStrength: "strong", Chains: chainRaw,
				EvidenceSig: evidenceSig, JudgedSig: evidenceSig, HintIDs: hintJSON,
			})
			s.noteReaderDecision(ctx, "adopted", fmt.Sprintf("%d:%d", taskID, relatedID))
			idsText := "[]"
			if len(hintIDs) > 0 {
				parts := make([]string, 0, len(hintIDs))
				for _, id := range hintIDs {
					parts = append(parts, fmt.Sprintf("#%d", id))
				}
				idsText = "[" + strings.Join(parts, ",") + "]"
			}
			msg := fmt.Sprintf("已采纳任务#%d（相关性 %d/100）：新增 %d 条逐接口/逐打法可消费提示，跳过 %d 条已存在提示；hint_ids=%s。规划者已唤醒，规划者/执行者逐条调用 complete_hint(hint_id=...) 消费。",
				relatedID, score, created, skipped, idsText)
			if failed > 0 {
				msg += fmt.Sprintf("；写提示失败 %d 条：%s", failed, strings.Join(failNotes, "；"))
			}
			if created == 0 && skipped == 0 && failed > 0 {
				return actool.Errorf(msg), nil
			}
			return actool.Text(msg), nil
		})
}

// validReaderNodeIDs 过滤 node_ids，只保留确实属于来源任务探索图的节点（防模型
// 编造 id 写进 hint 下钻入口），最多 n 个。
func (s *Server) validReaderNodeIDs(ctx context.Context, taskID int64, ids []int64, n int) []int64 {
	if taskID <= 0 || len(ids) == 0 || n <= 0 {
		return nil
	}
	uniq := make([]int64, 0, len(ids))
	seen := map[int64]bool{}
	for _, id := range ids {
		if id > 0 && !seen[id] {
			seen[id] = true
			uniq = append(uniq, id)
		}
	}
	if len(uniq) == 0 {
		return nil
	}
	rows, err := s.m.pg.QueryContext(ctx, `
SELECT en.id FROM exploration_nodes en JOIN tasks t ON t.exploration_id = en.exploration_id
WHERE t.id=$1 AND en.id = ANY($2) ORDER BY en.id`, taskID, uniq)
	if err != nil {
		return nil
	}
	defer rows.Close()
	out := make([]int64, 0, n)
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			out = append(out, id)
			if len(out) >= n {
				break
			}
		}
	}
	return out
}

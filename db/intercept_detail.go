package db

import (
	"database/sql"
	"encoding/json"
	"time"
)

// InterceptContextEntry is a bounded, recorded session event, not model reasoning.
type InterceptContextEntry struct {
	Kind      string `json:"kind"`
	Tool      string `json:"tool,omitempty"`
	ToolUseID string `json:"tool_use_id,omitempty"`
	Text      string `json:"text"`
	IsError   bool   `json:"is_error,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
}

// InterceptAudit is captured at review time. It is deliberately excluded from
// polling/list responses; old rows have no audit instead of reconstructed data.
type InterceptAudit struct {
	RunID            string                  `json:"run_id,omitempty"`
	ToolUseID        string                  `json:"tool_use_id,omitempty"`
	Correlation      string                  `json:"correlation"` // exact | ambiguous | unavailable
	InputDigest      string                  `json:"input_digest"`
	UserMessage      string                  `json:"user_message"`
	UserTruncated    bool                    `json:"user_truncated,omitempty"`
	Context          []InterceptContextEntry `json:"context"`
	ContextTruncated bool                    `json:"context_truncated,omitempty"`
	CapturedAt       time.Time               `json:"captured_at"`
	ModelFallback    bool                    `json:"model_fallback,omitempty"`
	ModelInput       json.RawMessage         `json:"model_input,omitempty"`
	ModelInputDigest string                  `json:"model_input_digest,omitempty"`
	InitialAction    string                  `json:"initial_action"`
	InitialReason    string                  `json:"initial_reason"`
	EffectiveAction  string                  `json:"effective_action,omitempty"`
	DecisionReason   string                  `json:"decision_reason,omitempty"`
	RuleName         string                  `json:"rule_name,omitempty"`
	ConfigDigest     string                  `json:"config_digest,omitempty"`
	ProfileID        int64                   `json:"profile_id,omitempty"`
	ExecutionStatus  string                  `json:"execution_status"`
	Output           string                  `json:"output,omitempty"`
	OutputTruncated  bool                    `json:"output_truncated,omitempty"`
	ExecutionEndedAt *time.Time              `json:"execution_ended_at,omitempty"`
	// Clarification 审批前「问规划者」的澄清问答（V13-CLARIFY）。
	// struct 化以便详情 API 原样透传给前端审批卡（否则 JSON 未定义字段会被丢掉，
	// 前端永远看不到四问——2026-12-02 用户反馈「没看到四问」的第二根因）。
	Clarification *InterceptClarification `json:"clarification,omitempty"`
}

// InterceptClarification 是澄清问答的结构化形态。
//
// 2026-12-07：补上取证式澄清的字段（summary/chain/rounds/tools_used/confidence/
// trace）。此前结构体只定义旧四问字段，反序列化时 JSON 里未声明的键被静默丢弃，
// 详情 API 返回的 clarification 是个空壳——前端自然只能显示兜底文案。
// 这是「判定说明还是老样子」的真正原因。
type InterceptClarification struct {
	Answered   *bool  `json:"answered,omitempty"` // false = 问了但没答上来
	Action     string `json:"action,omitempty"`
	DataChange string `json:"data_change,omitempty"`
	Impact     string `json:"impact,omitempty"`
	Reversible string `json:"reversible,omitempty"`
	What       string `json:"what,omitempty"` // 旧版四问字段（历史数据兼容）
	Why        string `json:"why,omitempty"`
	Changing   string `json:"changing,omitempty"`
	InScope    bool   `json:"in_scope,omitempty"`
	Evidence   string `json:"evidence,omitempty"`
	Verdict    string `json:"verdict,omitempty"`
	// 取证式澄清（2026-12-07）
	Summary         string               `json:"summary,omitempty"`
	Chain           []InterceptChainStep `json:"chain,omitempty"`
	Rounds          int                  `json:"rounds,omitempty"`
	Confidence      string               `json:"confidence,omitempty"`
	ToolsUsed       []string             `json:"tools_used,omitempty"`
	Trace           []InterceptTraceStep `json:"trace,omitempty"`
	Legacy          bool                 `json:"legacy,omitempty"`
	DataOwner       string               `json:"data_owner,omitempty"`
	DataType        string               `json:"data_type,omitempty"`
	SystemImpact    string               `json:"system_impact,omitempty"`
	EndpointPurpose string               `json:"endpoint_purpose,omitempty"`
}

// InterceptChainStep 是溯源链上的一步。
type InterceptChainStep struct {
	Step string `json:"step"`
	Find string `json:"find"`
	Ref  string `json:"ref,omitempty"`
}

// InterceptTraceStep 是取证过程的一轮记录。
type InterceptTraceStep struct {
	Round int    `json:"round"`
	Kind  string `json:"kind"`
	Text  string `json:"text"`
}

type InterceptDetail struct {
	InterceptApprovalRow
	Audit *InterceptAudit `json:"audit"`
}

func (d *DB) GetInterceptDetail(id int64) (*InterceptDetail, error) {
	var out InterceptDetail
	var raw []byte
	err := d.QueryRow(approvalRowSelectWithAudit+` WHERE ip.id=$1`, id).Scan(
		&out.ID, &out.RuleID, &out.ConversationID, &out.TaskID, &out.AgentName,
		&out.ToolName, &out.ToolInput, &out.Status, &out.Reason, &out.DecidedAt, &out.CreatedAt,
		&out.DecisionSource, &out.ConvTitle, &out.ConvAgentKey, &out.RuleName, &out.ClarifyState, &raw,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &out.Audit); err != nil {
			return nil, err
		}
	}
	return &out, nil
}

// ResolveIntercept atomically settles a pending request. A timeout cannot
// overwrite a human decision and repeat decisions cannot rewrite history.
func (d *DB) ResolveIntercept(id int64, status, action, reason string) (bool, error) {
	execution := "not_executed"
	if action == "allow" {
		execution = "awaiting_result"
	}
	patch, err := json.Marshal(map[string]any{
		"effective_action": action, "decision_reason": reason, "execution_status": execution,
	})
	if err != nil {
		return false, err
	}
	r, err := d.Exec(`UPDATE intercept_pending SET status=$2, decided_at=NOW(),
		audit=CASE WHEN audit IS NULL THEN NULL ELSE audit || $3::jsonb ||
        CASE WHEN $4='allow' AND audit->>'correlation' IS DISTINCT FROM 'exact'
        THEN '{"execution_status":"unknown"}'::jsonb ELSE '{}'::jsonb END END
        WHERE id=$1 AND status IN ('pending','clarifying')`, id, status, patch, action)
	if err != nil {
		return false, err
	}
	n, err := r.RowsAffected()
	return n == 1, err
}

// CompleteIntercept only updates the exact recorded call after it was allowed.
// A blocked tool_result must never be presented as a failed execution.
func (d *DB) CompleteIntercept(id int64, runID, toolUseID, status, output string, truncated bool) error {
	patch, err := json.Marshal(map[string]any{
		"execution_status": status, "output": output, "output_truncated": truncated,
		"execution_ended_at": time.Now().UTC(),
	})
	if err != nil {
		return err
	}
	_, err = d.Exec(`UPDATE intercept_pending SET audit=audit || $4::jsonb
		WHERE id=$1 AND audit->>'run_id'=$2 AND audit->>'tool_use_id'=$3
		AND audit->>'effective_action'='allow' AND audit->>'execution_status'='awaiting_result'`,
		id, runID, toolUseID, patch)
	return err
}

// AppendInterceptAuditField 把一段 JSON 对象合并进 pending 行的 audit 字段。
// 审批前的自动澄清（V13-CLARIFY）用它把「问规划者」的问答写进行内，人工审批卡
// 与历史列表都能看到。幂等无害：多次合并只是追加键。
func (d *DB) AppendInterceptAuditField(id int, patch json.RawMessage) error {
	if id <= 0 || len(patch) == 0 {
		return nil
	}
	_, err := d.Exec(`UPDATE intercept_pending SET audit=audit || $2::jsonb WHERE id=$1`, id, []byte(patch))
	return err
}

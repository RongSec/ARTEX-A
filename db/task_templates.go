package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgconn"
)

const (
	MaxTaskTemplateNameRunes = 120
	MaxTaskTemplateTextRunes = 16000
)

var (
	ErrTaskTemplateInvalid      = errors.New("invalid task template")
	ErrTaskTemplateNameConflict = errors.New("task template name already exists")
	ErrTaskTemplateNotFound     = errors.New("task template not found")
)

// TaskTemplate is a reusable task preset (description/goal + optional category
// and task-level intercept/allow rules).
type TaskTemplate struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	NKey        string `json:"-"`
	Description string `json:"description"`
	// Targets 模板预置的资产清单（一行一个 URL/IP/域名/CIDR）。应用模板时
	// 原样填进任务创建的资产框，用户仍可增删后解析。
	Targets        string                   `json:"targets"`
	Goal           string                   `json:"goal"`
	CategoryID     *int64                   `json:"category_id"`
	InterceptRules []TaskInterceptRuleInput `json:"intercept_rules"`
	// Constraints 模板自带的操作约束；应用模板时原样带进创建表单。
	Constraints []ConstraintInput `json:"constraints"`
	// PlannerGoal 是「描述解析」产出的目标全文：建任务时直接作为 task.goal，
	// 规划者每轮读它，不再现场拆解。
	PlannerGoal string `json:"planner_goal"`
	// Goals 是解析出的目标条目（{text, vulnclass}），建任务时逐条种成 goal 节点。
	Goals     []TemplateGoal `json:"goals"`
	CreatedAt time.Time      `json:"created_at"`
	UpdatedAt time.Time      `json:"updated_at"`
}

// TaskTemplateInput is the create/update payload after normalization.
type TaskTemplateInput struct {
	PlannerGoal    string
	Goals          []TemplateGoal
	Name           string
	Description    string
	Targets        string
	Goal           string
	CategoryID     *int64
	InterceptRules []TaskInterceptRuleInput
	Constraints    []ConstraintInput
}

// TaskTemplatePatch changes only fields flagged as set. Name/Description/Goal use
// non-nil pointers; CategoryID/InterceptRules use explicit Set flags (so a nil
// CategoryID can mean "clear" when SetCategoryID is true).
type TaskTemplatePatch struct {
	Name              *string
	Description       *string
	Targets           *string
	Goal              *string
	CategoryID        *int64
	SetCategoryID     bool
	InterceptRules    []TaskInterceptRuleInput
	SetInterceptRules bool
	Constraints       []ConstraintInput
	SetConstraints    bool
	// PlannerGoal/Goals 是「解析描述」的产物；nil=不改。
	PlannerGoal *string
	Goals       *[]TemplateGoal
}

// TemplateGoal 是模板预拆解的一条目标（与 agent.GoalSpec 同构，避免循环依赖）。
type TemplateGoal struct {
	Text      string `json:"text"`
	VulnClass string `json:"vulnclass,omitempty"`
}

const taskTemplateCols = `id, name, nkey, description, targets, goal, category_id, intercept_rules, constraints, planner_goal, goals, created_at, updated_at`

func scanTaskTemplate(row interface{ Scan(...any) error }) (TaskTemplate, error) {
	var t TaskTemplate
	var rulesRaw, constraintsRaw []byte
	var goalsRaw []byte
	if err := row.Scan(&t.ID, &t.Name, &t.NKey, &t.Description, &t.Targets, &t.Goal, &t.CategoryID, &rulesRaw, &constraintsRaw, &t.PlannerGoal, &goalsRaw, &t.CreatedAt, &t.UpdatedAt); err != nil {
		return t, err
	}
	t.Goals = []TemplateGoal{}
	if len(goalsRaw) > 0 {
		_ = json.Unmarshal(goalsRaw, &t.Goals)
	}
	t.Constraints = []ConstraintInput{}
	if len(constraintsRaw) > 0 {
		if err := json.Unmarshal(constraintsRaw, &t.Constraints); err != nil {
			return t, err
		}
		if t.Constraints == nil {
			t.Constraints = []ConstraintInput{}
		}
	}
	t.InterceptRules = []TaskInterceptRuleInput{}
	if len(rulesRaw) > 0 {
		if err := json.Unmarshal(rulesRaw, &t.InterceptRules); err != nil {
			return t, err
		}
		if t.InterceptRules == nil {
			t.InterceptRules = []TaskInterceptRuleInput{}
		}
	}
	return t, nil
}

// marshalTemplateRules serializes a template's rule snapshot to JSONB text,
// always producing a JSON array (never null).
func marshalTemplateRules(rules []TaskInterceptRuleInput) ([]byte, error) {
	if rules == nil {
		rules = []TaskInterceptRuleInput{}
	}
	return json.Marshal(rules)
}

// normalizeTemplateConstraints 校验并去重模板约束（kind allow/deny、text 非空，
// 去重按 kind+text；上限 100 条，防止把模板当约束仓库）。
func normalizeTemplateConstraints(items []ConstraintInput) ([]ConstraintInput, error) {
	out := make([]ConstraintInput, 0, len(items))
	seen := map[string]bool{}
	for _, it := range items {
		kind := strings.ToLower(strings.TrimSpace(it.Kind))
		text := strings.TrimSpace(it.Text)
		if kind != "allow" && kind != "deny" {
			return nil, fmt.Errorf("%w: constraint kind must be allow or deny", ErrTaskTemplateInvalid)
		}
		if text == "" {
			continue
		}
		if utf8.RuneCountInString(text) > 200 {
			return nil, fmt.Errorf("%w: constraint text exceeds 200 characters", ErrTaskTemplateInvalid)
		}
		key := kind + "\x00" + text
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, ConstraintInput{Kind: kind, Text: text})
	}
	if len(out) > 100 {
		return nil, fmt.Errorf("%w: too many constraints (max 100)", ErrTaskTemplateInvalid)
	}
	return out, nil
}

func marshalTemplateConstraints(items []ConstraintInput) ([]byte, error) {
	if items == nil {
		items = []ConstraintInput{}
	}
	return json.Marshal(items)
}

// taskTemplateName normalizes display whitespace while preserving the user's case.
func taskTemplateName(name string) string { return strings.Join(strings.Fields(name), " ") }

// taskTemplateNKey is the case-insensitive identity used by the unique index.
func taskTemplateNKey(name string) string { return strings.ToLower(taskTemplateName(name)) }

func normalizeTaskTemplateInput(in TaskTemplateInput) (TaskTemplateInput, string, error) {
	in.Name = taskTemplateName(in.Name)
	in.Description = strings.TrimSpace(in.Description)
	in.Goal = strings.TrimSpace(in.Goal)
	switch {
	case in.Name == "":
		return in, "", fmt.Errorf("%w: name is required", ErrTaskTemplateInvalid)
	case utf8.RuneCountInString(in.Name) > MaxTaskTemplateNameRunes:
		return in, "", fmt.Errorf("%w: name exceeds %d characters", ErrTaskTemplateInvalid, MaxTaskTemplateNameRunes)
	case in.Description == "":
		return in, "", fmt.Errorf("%w: description is required", ErrTaskTemplateInvalid)
	case utf8.RuneCountInString(in.Description) > MaxTaskTemplateTextRunes:
		return in, "", fmt.Errorf("%w: description exceeds %d characters", ErrTaskTemplateInvalid, MaxTaskTemplateTextRunes)
	// goal 是**可选**字段：UI 上标了「（可选）」，后端就不能强制。
	// 语义上它只是「更具体的可核验目标」，留空时应用模板会按资产生成。
	case utf8.RuneCountInString(in.Goal) > MaxTaskTemplateTextRunes:
		return in, "", fmt.Errorf("%w: goal exceeds %d characters", ErrTaskTemplateInvalid, MaxTaskTemplateTextRunes)
	}
	constraints, err := normalizeTemplateConstraints(in.Constraints)
	if err != nil {
		return in, "", err
	}
	in.Constraints = constraints
	in.Targets = strings.TrimSpace(in.Targets)
	if utf8.RuneCountInString(in.Targets) > MaxTaskTemplateTextRunes {
		return in, "", fmt.Errorf("%w: targets exceeds %d characters", ErrTaskTemplateInvalid, MaxTaskTemplateTextRunes)
	}
	return in, taskTemplateNKey(in.Name), nil
}

func normalizeTaskTemplatePatch(patch TaskTemplatePatch) (TaskTemplatePatch, *string, error) {
	if patch.Name == nil && patch.Description == nil && patch.Goal == nil && patch.Targets == nil &&
		patch.PlannerGoal == nil && patch.Goals == nil &&
		!patch.SetCategoryID && !patch.SetInterceptRules && !patch.SetConstraints {
		return patch, nil, fmt.Errorf("%w: no fields supplied", ErrTaskTemplateInvalid)
	}
	var nkey *string
	if patch.Name != nil {
		name := taskTemplateName(*patch.Name)
		if name == "" {
			return patch, nil, fmt.Errorf("%w: name is required", ErrTaskTemplateInvalid)
		}
		if utf8.RuneCountInString(name) > MaxTaskTemplateNameRunes {
			return patch, nil, fmt.Errorf("%w: name exceeds %d characters", ErrTaskTemplateInvalid, MaxTaskTemplateNameRunes)
		}
		key := taskTemplateNKey(name)
		patch.Name = &name
		nkey = &key
	}
	if patch.SetConstraints {
		constraints, err := normalizeTemplateConstraints(patch.Constraints)
		if err != nil {
			return patch, nil, err
		}
		patch.Constraints = constraints
	}
	if patch.Targets != nil {
		targets := strings.TrimSpace(*patch.Targets)
		if utf8.RuneCountInString(targets) > MaxTaskTemplateTextRunes {
			return patch, nil, fmt.Errorf("%w: targets exceeds %d characters", ErrTaskTemplateInvalid, MaxTaskTemplateTextRunes)
		}
		patch.Targets = &targets
	}
	if patch.Description != nil {
		description := strings.TrimSpace(*patch.Description)
		if description == "" {
			return patch, nil, fmt.Errorf("%w: description is required", ErrTaskTemplateInvalid)
		}
		if utf8.RuneCountInString(description) > MaxTaskTemplateTextRunes {
			return patch, nil, fmt.Errorf("%w: description exceeds %d characters", ErrTaskTemplateInvalid, MaxTaskTemplateTextRunes)
		}
		patch.Description = &description
	}
	if patch.Goal != nil {
		// 目标说明可空：留空时任务侧按资产生成，与任务创建口径一致。
		goal := strings.TrimSpace(*patch.Goal)
		if utf8.RuneCountInString(goal) > MaxTaskTemplateTextRunes {
			return patch, nil, fmt.Errorf("%w: goal exceeds %d characters", ErrTaskTemplateInvalid, MaxTaskTemplateTextRunes)
		}
		patch.Goal = &goal
	}
	return patch, nkey, nil
}

func taskTemplateUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

// CreateTaskTemplate inserts one globally reusable preset.
func (d *DB) CreateTaskTemplate(in TaskTemplateInput) (*TaskTemplate, error) {
	in, nkey, err := normalizeTaskTemplateInput(in)
	if err != nil {
		return nil, err
	}
	rulesJSON, err := marshalTemplateRules(in.InterceptRules)
	if err != nil {
		return nil, err
	}
	constraintsJSON, err := marshalTemplateConstraints(in.Constraints)
	if err != nil {
		return nil, err
	}
	goalsJSON, gerr := json.Marshal(in.Goals)
	if gerr != nil {
		return nil, gerr
	}
	if in.Goals == nil {
		goalsJSON = []byte("[]")
	}
	t, err := scanTaskTemplate(d.QueryRow(`
INSERT INTO task_templates(name, nkey, description, targets, goal, category_id, intercept_rules, constraints, planner_goal, goals)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb)
ON CONFLICT (nkey) DO NOTHING
RETURNING `+taskTemplateCols, in.Name, nkey, in.Description, in.Targets, in.Goal, in.CategoryID, rulesJSON, constraintsJSON, in.PlannerGoal, string(goalsJSON)))
	if err == sql.ErrNoRows {
		return nil, ErrTaskTemplateNameConflict
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// ListTaskTemplates returns the most recently maintained templates first.
func (d *DB) ListTaskTemplates() ([]*TaskTemplate, error) {
	// 软删：默认只列未删除的（deleted_at IS NULL）。
	rows, err := d.Query(`SELECT ` + taskTemplateCols + ` FROM task_templates
		WHERE deleted_at IS NULL ORDER BY updated_at DESC, id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*TaskTemplate{}
	for rows.Next() {
		t, err := scanTaskTemplate(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, &t)
	}
	return out, rows.Err()
}

// GetTaskTemplate returns nil when id does not exist.
func (d *DB) GetTaskTemplate(id int64) (*TaskTemplate, error) {
	t, err := scanTaskTemplate(d.QueryRow(`SELECT `+taskTemplateCols+` FROM task_templates WHERE id=$1`, id))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// UpdateTaskTemplate replaces the editable fields of one preset.
func (d *DB) UpdateTaskTemplate(id int64, in TaskTemplateInput) (*TaskTemplate, error) {
	in, _, err := normalizeTaskTemplateInput(in)
	if err != nil {
		return nil, err
	}
	return d.PatchTaskTemplate(id, TaskTemplatePatch{
		Name: &in.Name, Description: &in.Description, Targets: &in.Targets, Goal: &in.Goal,
		Constraints: in.Constraints, SetConstraints: true,
	})
}

// PatchTaskTemplate atomically changes only the supplied fields. Keeping the
// merge in one UPDATE prevents concurrent disjoint PATCH requests from losing
// each other's changes.
func (d *DB) PatchTaskTemplate(id int64, patch TaskTemplatePatch) (*TaskTemplate, error) {
	patch, nkey, err := normalizeTaskTemplatePatch(patch)
	if err != nil {
		return nil, err
	}
	rulesJSON, err := marshalTemplateRules(patch.InterceptRules)
	if err != nil {
		return nil, err
	}
	constraintsJSON, err := marshalTemplateConstraints(patch.Constraints)
	if err != nil {
		return nil, err
	}
	t, err := scanTaskTemplate(d.QueryRow(`UPDATE task_templates
SET name=CASE WHEN $2 THEN $3::text ELSE name END,
    nkey=CASE WHEN $2 THEN $4::text ELSE nkey END,
    description=CASE WHEN $5 THEN $6::text ELSE description END,
    goal=CASE WHEN $7 THEN $8::text ELSE goal END,
    category_id=CASE WHEN $9 THEN $10::bigint ELSE category_id END,
    intercept_rules=CASE WHEN $11 THEN $12::jsonb ELSE intercept_rules END,
    constraints=CASE WHEN $13 THEN $14::jsonb ELSE constraints END,
    targets=CASE WHEN $15 THEN $16::text ELSE targets END,
    planner_goal=CASE WHEN $17 THEN $18::text ELSE planner_goal END,
    goals=CASE WHEN $19 THEN $20::jsonb ELSE goals END
WHERE id=$1
RETURNING `+taskTemplateCols,
		id,
		patch.Name != nil, patch.Name, nkey,
		patch.Description != nil, patch.Description,
		patch.Goal != nil, patch.Goal,
		patch.SetCategoryID, patch.CategoryID,
		patch.SetInterceptRules, rulesJSON,
		patch.SetConstraints, constraintsJSON,
		patch.Targets != nil, patch.Targets,
		patch.PlannerGoal != nil, derefTemplateStr(patch.PlannerGoal),
		patch.Goals != nil, templateGoalsJSON(patch.Goals),
	))
	if err == sql.ErrNoRows {
		return nil, ErrTaskTemplateNotFound
	}
	if taskTemplateUniqueViolation(err) {
		return nil, ErrTaskTemplateNameConflict
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// DeleteTaskTemplate deletes one preset and reports whether it existed.
// DeleteTaskTemplate 软删（2026-12-08）：置 deleted_at，可用 RestoreTaskTemplate 恢复。
func (d *DB) DeleteTaskTemplate(id int64) (bool, error) {
	result, err := d.Exec(`UPDATE task_templates SET deleted_at=NOW(), updated_at=NOW()
		WHERE id=$1 AND deleted_at IS NULL`, id)
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	return n > 0, err
}

// ApplyTaskTemplateToTask 把任务模板的内容写进一个已存在任务：
// 描述（{target} 已替换）、分类、以及（未起跑任务的）目标。
//
// 只改「还没跑过」的任务的目标：goal 会决定 goal 节点与整轮规划，跑到一半换目标
// 等于把图和目标对不上账；描述/分类只是元信息，跟着模板走没问题。
func (d *DB) ApplyTaskTemplateToTask(taskID int64, description, goal string, categoryID *int64, applyGoal bool) error {
	if taskID <= 0 {
		return nil
	}
	_, err := d.Exec(`UPDATE tasks SET
  description = CASE WHEN $2 = '' THEN description ELSE $2 END,
  goal = CASE WHEN $4::boolean THEN $3 ELSE goal END,
  category_id = COALESCE($5, category_id),
  updated_at = now()
WHERE id = $1 AND deleted_at IS NULL`, taskID, description, goal, applyGoal, categoryID)
	return err
}

// ReplaceTaskTemplateConstraints 用模板自带的约束整段替换任务里 origin='template'
// 的条目（任务自己的 human/project 约束不动）。插入受 (exploration_id,kind,text)
// 唯一索引保护：与项目/人工约束同文时不会叠加第二份重复行。
func (d *DB) ReplaceTaskTemplateConstraints(explorationID int64, items []ConstraintInput) error {
	if explorationID <= 0 {
		return nil
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`DELETE FROM task_constraints WHERE exploration_id=$1 AND origin='template'`, explorationID); err != nil {
		return err
	}
	for _, it := range items {
		kind := strings.ToLower(strings.TrimSpace(it.Kind))
		text := strings.TrimSpace(it.Text)
		if (kind != "allow" && kind != "deny") || text == "" {
			continue
		}
		if _, err := tx.Exec(`INSERT INTO task_constraints(exploration_id, kind, text, origin) VALUES ($1,$2,$3,'template')
ON CONFLICT (exploration_id, kind, text) DO NOTHING`, explorationID, kind, text); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// derefTemplateStr 取字符串指针的值（nil → 空串，仅用于 SQL 参数占位）。
func derefTemplateStr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// templateGoalsJSON 把目标列表序列化成 JSON（nil → "[]"）。
func templateGoalsJSON(goals *[]TemplateGoal) string {
	if goals == nil {
		return "[]"
	}
	raw, err := json.Marshal(*goals)
	if err != nil {
		return "[]"
	}
	return string(raw)
}

// ListDeletedTaskTemplates 列出被软删的模板（可恢复）。
func (d *DB) ListDeletedTaskTemplates() ([]*TaskTemplate, error) {
	rows, err := d.Query(`SELECT ` + taskTemplateCols + ` FROM task_templates
		WHERE deleted_at IS NOT NULL ORDER BY deleted_at DESC, id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*TaskTemplate{}
	for rows.Next() {
		t, err := scanTaskTemplate(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, &t)
	}
	return out, rows.Err()
}

// RestoreTaskTemplate 恢复被软删的模板。
func (d *DB) RestoreTaskTemplate(id int64) (bool, error) {
	r, err := d.Exec(`UPDATE task_templates SET deleted_at=NULL, updated_at=NOW() WHERE id=$1`, id)
	if err != nil {
		return false, err
	}
	n, err := r.RowsAffected()
	return n > 0, err
}

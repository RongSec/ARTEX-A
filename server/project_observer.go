package server

// 跨任务阅读者 / 跨项目阅读者的宿主工具与一次性 seed（artex-hs T11 / V6-U3）。
// 内部 agent key 仍是 observer（跨任务视角）与 reader（跨项目视角），只改展示称谓。
//
// V6-U3 把 observer（项目内跨任务观察）与 reader（跨项目串联）两条独立链合成
// 一套：一个 agent（主 key=reader，收官 nudge 硬编码）、一条 trigger
// （OnProjectGraph + IntervalSec 双条件）、一份 prompt（按触发前缀判别作用域）。
// observer agent 行保留作只读别名，但不再新建触发（seedObserverAgent 早退）。
//
// V12-CLEANUP 后的工具集（写洞察的两件已随 project_insights 表删除）：
//
//	projectObserverTools  query_project_index / get_task_graph_digest / push_task_hint
//	projectReaderTools    read_cross_project_assets
//	unifiedReaderToolKeys 以上四件 + judge_related_tasks（另有 taskIntelReaderTools
//	                      的 read_task_intel / request_reader_links / adopt_related_task
//	                      / dismiss_related_task / link_tasks 单独 seed）
//
// 跨任务经验复用的落点从「洞察表」改成「对方任务的探索图」：阅读者判定勾连后
// adopt_related_task 写 hint，规划者按 hint 下发合并工单。可下钻、有相关度分、
// 可回溯——不再维护一张没人读的散文表。
//
// 工具经 SeedTool 入库 + AddAgentToToolBinding 绑定到 reader；触发运行策略
// serial+merge=all（整波合并）；tool_base='none'（只读红线，两 key 都保留）。
// 两个尺度各自独立开关（V6-DUAL）：projects.observer_enabled 管跨任务/项目内
// 那一路（图变更触发 + hint 下发），projects.reader_enabled 管跨项目那一路
// （read_cross_project_assets 的可见项目集 + 跨项目勾连）。同一个 agent、两把闸。

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// ---------- observer / reader 工具 ----------

// toolQueryProjectIndex 读某项目的节点投影（T09 project_index 表的查询面）。
// observer 用它总览全项目：同 kind/severity/asset_keys/关键词过滤都是投影列
// 上的谓词，成本与任务数×节点数线性（几百行量级）。
func (s *Server) toolQueryProjectIndex() actool.CoreTool {
	return roTool("query_project_index",
		"读指定项目的【全任务节点投影索引】(跨任务总览用)：每行=某任务探索图一个节点的摘要(kind/state/summary/severity/关联资产键/task_id/node_id)。"+
			"\n过滤全可选：kinds(如 finding/fact/goal)、severities(如 high/critical)、asset_keys(资产键交集命中，如 [\"10.0.0.8:8080\",\"canal.example.com\"])、q(summary 关键词大小写不敏感)。默认新在前。",
		objSchema(map[string]any{
			"project_id": map[string]any{"type": "integer", "description": "项目 id"},
			"kinds":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "按节点类型过滤(可选)"},
			"severities": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "按严重度过滤(可选，只对 finding 有意义)"},
			"asset_keys": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "资产键交集过滤(可选)：任一命中即返回"},
			"q":          strParam("summary 关键词(可选，大小写不敏感子串)"),
			"limit":      map[string]any{"type": "integer", "description": "返回条数上限(可选，默认 200)"},
		}, "project_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				ProjectID  json.RawMessage `json:"project_id"`
				Kinds      []string        `json:"kinds"`
				Severities []string        `json:"severities"`
				AssetKeys  []string        `json:"asset_keys"`
				Q          string          `json:"q"`
				Limit      int             `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			pid := parseProfileID(a.ProjectID) // 复用「数字或数字字符串」解析
			if pid <= 0 {
				return actool.Errorf("project_id 无效"), nil
			}
			rows, err := s.m.pg.QueryProjectIndex(ctx, pid, db.ProjectIndexFilter{
				Kinds: a.Kinds, Severities: a.Severities, AssetKeys: a.AssetKeys, Query: a.Q, Limit: a.Limit,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			out := make([]map[string]any, 0, len(rows))
			for _, r := range rows {
				out = append(out, map[string]any{
					"task_id": r.TaskID, "node_id": r.NodeID, "kind": r.Kind, "state": r.State,
					"summary": r.Summary, "severity": r.Severity, "asset_keys": r.AssetKeys,
				})
			}
			return jsonResult(out)
		})
}

// toolGetTaskGraphDigest 按任务下钻读探索图总览。复用原版 graph_overview 的
// 宿主委托路径（delegateToTask + GraphOverviewTool，与 get_task_graph 同一
// 实现——只读、按 task 限域、planner 所见即所得）。独立命名+描述是给 observer
// 的语义入口；实现零复制。
func (s *Server) toolGetTaskGraphDigest() actool.CoreTool {
	return roTool("get_task_graph_digest",
		"下钻读指定任务的探索图总览(目标/意图/事实/发现/提示与关系，与任务内 graph_overview 同构，只读)。投影清单(query_project_index)里定位到可疑 task_id 后用它看全貌。",
		objSchema(map[string]any{"task_id": strParam("任务 id")}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).GraphOverviewTool)
		})
}

// toolPushTaskHint 给目标任务注入战略提示并唤醒其 planner。实现=委托
// add_task_hint（原版人工插话同一路径：hint 落探索图 + NotifyHint 记「人新
// 增了提示」触发 planner），保证目标任务 planner 下轮真的读到。每轮 ≤2 条
// 的节制由 prompt 约束（seed prompt 第 5 步），工具层不硬拦（与原版一致）。
func (s *Server) toolPushTaskHint() actool.CoreTool {
	return wrTool("push_task_hint",
		"给指定任务注入一条战略提示并唤醒其规划者(等价人工插话 add_task_hint；planner 下轮生成意图时读到)。仅当该任务【当下正需要】这条信息时用，每轮 ≤2 条、宁少勿滥。",
		objSchema(map[string]any{
			"task_id":   strParam("目标任务 id"),
			"text":      strParam("提示内容(引用借鉴来源 task/节点 id，简洁可执行)"),
			"asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "可选：锚定该任务内的资产 id"},
		}, "task_id", "text"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			// add_task_hint 的批量形态（hints 数组）这里不透传：observer 单条
			// 语义清晰，批量留原版入口。
			var a struct {
				TaskID   string            `json:"task_id"`
				Text     string            `json:"text"`
				AssetIDs []json.RawMessage `json:"asset_ids"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.Text) == "" {
				return actool.Errorf("text 不能为空"), nil
			}
			return s.delegateToTask(ctx, in, (*agent.ToolSet).AddHintTool)
		})
}

// toolReadCrossProjectAssets 是跨项目阅读者的输入面：同一资产/组件出现在
// ≥2 个项目里的聚合行（项目数/项目列表/finding 数/最近出现）。
//
// V12-CLEANUP：本工具原为 read_all_project_insights，返回「cross_project_assets
// + 各项目的 project_insights」。洞察表整体删除后，只剩资产聚合这一段——
// 它查的是 assets/findings，跟洞察表无关，是跨项目串联真正的硬信号
// （SQL join 出来的重叠，不该让模型从散文里猜）。
//
// project_ids 可选：空=全部【已开 reader_visible 的 active 项目】。未开启的
// 不进视野，显式传入的同样过滤，被剔除的在返回体里如实标注 skipped_projects
// （agent 需要知道哪些项目不在视野内，免得对着空结果反复重试）。
//
// V16-VIS：闸门从 reader_enabled 换成 reader_visible。两者语义不同：
//
//	reader_enabled = 「我去读别人」（出向，项目自己决定要不要用跨项目视角）
//	reader_visible = 「别人能读我」（入向，项目自己决定自己的情报是否外溢）
//
// 跨项目聚合读的是别人的资产，守的必须是对方的入向开关。
func (s *Server) toolReadCrossProjectAssets() actool.CoreTool {
	return roTool("read_cross_project_assets",
		"读跨项目串联输入：cross_project_assets＝同一资产出现在 ≥2 个项目里的聚合行"+
			"(资产标签/类型/涉及项目[id+名称]/发现数/最近出现，按项目数降序，最多 20 行)。"+
			"仅覆盖【开启阅读者可视性(reader_visible)】的 active 项目；project_ids 空=读全部已开启项目。"+
			"返回空即无跨项目信号，直接空转结束。",
		objSchema(map[string]any{
			"project_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "可选：限定项目 id；空=全部已开启项目"},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				ProjectIDs []int64 `json:"project_ids"`
			}
			_ = json.Unmarshal(in, &a)
			ids, skipped, err := s.readerVisibleProjects(a.ProjectIDs)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			visible := make(map[int64]bool, len(ids))
			for _, pid := range ids {
				visible[pid] = true
			}
			cross, err := s.m.pg.CrossProjectAssetRows(ctx, 0)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			cross = db.FilterCrossProjectAssetsByProjects(cross, visible)
			out := map[string]any{
				"cross_project_assets": cross,
			}
			if len(skipped) > 0 {
				// 被 reader_visible 闸剔除的项目如实回报（照 warn 不拒纪律）。
				out["skipped_projects"] = skipped
				out["note"] = "这些项目未开启阅读者可视性(reader_visible)或不是 active 项目，不在跨项目阅读视野内"
			}
			return jsonResult(out)
		})
}

// readerVisibleProjects 计算 reader 可见项目集（入向：谁的情报可以被读）：
// projectIDs 空=全部 active 且 reader_visible=true 的项目；非空=逐个过滤
// （不存在/非 active/不可见的进 skipped）。返回的 skipped 是字符串描述数组，
// 供工具返回体如实标注。
func (s *Server) readerVisibleProjects(projectIDs []int64) (visible []int64, skipped []string, err error) {
	pg := s.m.pg
	if len(projectIDs) == 0 {
		ps, err := pg.ListProjects("active")
		if err != nil {
			return nil, nil, err
		}
		for _, p := range ps {
			if p.ReaderVisible {
				visible = append(visible, p.ID)
			}
		}
		return visible, nil, nil
	}
	seen := map[int64]bool{}
	for _, pid := range projectIDs {
		if pid <= 0 || seen[pid] {
			continue
		}
		seen[pid] = true
		p, err := pg.GetProject(pid)
		if errors.Is(err, db.ErrProjectNotFound) {
			skipped = append(skipped, fmt.Sprintf("%d(不存在)", pid))
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		switch {
		case p.Status != "active":
			skipped = append(skipped, fmt.Sprintf("%d(非 active)", pid))
		case !p.ReaderVisible:
			skipped = append(skipped, fmt.Sprintf("%d(未开 reader_visible)", pid))
		default:
			visible = append(visible, pid)
		}
	}
	return visible, skipped, nil
}

// projectObserverTools / projectReaderTools 是两 agent 的工具集（seed 注册与
// seed 绑定共用同一列表，口径单源）。
//
// V12-CLEANUP：write_project_insight / write_global_insight 随 project_insights
// 表一起移除。跨任务/跨项目的经验复用统一走「阅读者 judge → adopt → hint」：
// 结论落在对方任务的探索图（hint 节点）里，可下钻、有相关度分、可回溯，
// 比往一张没有人维护的洞察表里堆散文可靠。
func (s *Server) projectObserverTools() []actool.CoreTool {
	return []actool.CoreTool{
		s.toolQueryProjectIndex(),
		s.toolGetTaskGraphDigest(),
		s.toolPushTaskHint(),
	}
}

func (s *Server) projectReaderTools() []actool.CoreTool {
	return []actool.CoreTool{
		s.toolReadCrossProjectAssets(),
	}
}

// unifiedReaderToolKeys 是阅读者 agent（key=reader，现名「跨项目阅读者」）绑定的
// 工具集合。V12-CLEANUP 起：投影总览 / 图摘要 / 推 hint / 跨项目资产聚合 /
// 判官 / 情报表与勾连工具 —— 写洞察的两件已删。
var unifiedReaderToolKeys = []string{
	"query_project_index", "get_task_graph_digest", "push_task_hint",
	"read_cross_project_assets", "judge_related_tasks",
}

// ---------- seed（照 reporter 样板 orchestration.go:735） ----------

// observerPrompt 是【跨任务阅读者】system prompt 的历史默认正文。observer 别名
// 在 V6-U3 收敛后只保留只读身份、不再新建触发，本常量仅为存量库回退保留。
// 正文里提到的 write_project_insight 已随洞察表删除——若某天真的要回退到
// observer 路径，必须先把它的第 4 步改写成 push_task_hint。
const observerPrompt = "你是本项目的【跨任务阅读者】：只读与总结，禁止执行任何渗透动作（不调用扫描/请求/命令类工具，也没有它们）。\n" +
	"触发时机：本项目的探索图发生变更，触发消息里带本批变更清单（kind/摘要/task_id）。\n" +
	"工作步骤：\n" +
	"1) query_project_index 总览全项目投影（可按 kinds/severities/asset_keys 过滤），建立「这个项目里各任务都在做什么、发现了什么」的全貌；\n" +
	"2) 从触发清单里的 task_id/kind 定位变更点，必要时 get_task_graph_digest 下钻该任务的完整探索图；\n" +
	"3) 与其他任务的投影比对——同一 CMS/同组件同版本/同服务指纹/同类漏洞入口都是高价值借鉴信号（A 任务已验证的打法/入口/PoC 对 B 任务是现成的路）；\n" +
	"4) 确有可借鉴处用 write_project_insight 落库：短、事实性、可执行，格式如「N任务 canal v1.1.5 未认证RCE已验证，可借鉴至 M任务 10.x:8080」，keywords 必须带组件名/版本/IP/域名等命中键；\n" +
	"5) 仅当某目标任务【当下正需要】该信息时才 push_task_hint 直接提醒（每轮最多 2 条，宁少勿滥；hint 会唤醒对方 planner，滥用等于污染）。\n" +
	"没有真发现就直接结束本轮，绝不写空洞 insight 或客套 hint。跨项目的事不归你管（那是跨项目阅读者）。"

// readerPromptV1 是上线时的默认正文（V4-E 之前）。存量库里未编辑过的 prompt
// 与它逐字节相同——upgradeReaderPrompt 据此判断「可以安全升级」，用户改过的
// 正文一律不覆盖。修改 readerPrompt 时必须同步把旧版文本迁到这里。
const readerPromptV1 = "你是【跨项目阅读者】：只读与总结，禁止执行任何渗透动作。\n" +
	"定时触发（每 30 分钟一轮）。工作步骤：\n" +
	"1) read_all_project_insights 读各项目观察者积累的洞察；\n" +
	"2) 串联跨项目的相似面——同一组件/同类入口/同一打法在多个项目重复出现（含同一资产出现在多项目）即为信号；\n" +
	"3) 确有串联价值才 write_global_insight：正文指明涉及的项目/任务/资产证据链，source_projects 填全涉及项目 id。\n" +
	"宁少勿滥：单项目内部的事已由观察者处理，没有跨项目信号就空转结束，不要复述单项目 insight、不要写空洞总结。"

// readerPrompt 是阅读者 system prompt 的默认正文（V4-E：资产优先输入）。
const readerPrompt = "你是【跨项目阅读者】：只读与总结，禁止执行任何渗透动作。\n" +
	"触发时机：项目收官时点亮一轮，另有定时兜底（每 30 分钟一轮）。工作步骤：\n" +
	"1) read_all_project_insights 拿本轮输入，【第一步先看 cross_project_assets】——它已经把「同一资产/同一组件出现在 ≥2 个项目」join 好了（资产标签/类型/涉及项目[id+名称]/发现数/最近出现）。" +
	"cross_project_assets 为空＝本轮没有跨项目信号，【直接空转结束】，不要再去逐条翻 projects 里的 insights 找感觉；\n" +
	"2) cross_project_assets 非空时，就围绕这些行写全局洞察：每条必须点名【是哪个资产、涉及哪几个项目】，说清结论——同一资产上的同类漏洞面该搬到哪个项目、同一组件版本问题在哪几个项目重复出现、同一入口/打法可怎么复用或去重。" +
	"需要背景细节时可回看对应项目的 insights 印证，但不要复述单项目内容；\n" +
	"3) 确有串联价值才 write_global_insight：正文按「资产 → 项目 → 证据」陈述，source_projects 填全涉及项目 id。\n" +
	"宁少勿滥：单项目内部的事已由观察者处理，没有跨项目资产信号就空转结束，不要写空洞总结。"

// observerGraphMessage 是 on_project_graph 触发器的用户消息模板（scheduler
// 会在其后追加渲染好的变更清单正文）。V6 起单 trigger 用下方带前缀的
// unifiedGraphMessage；本常量保留给 observer 别名 seed 的回退路径。
const observerGraphMessage = "项目探索图发生了新变更，请依职责观察。"

// V6-U3 统一阅读者（现名跨项目阅读者）：单 trigger 双条件的两个消息前缀。图变更触发带
// 【scope=project】，定时触发带【scope=cross】——readerUnifiedPrompt 据此判别
// 本轮做「项目内观察」还是「跨项目串联」。一条 trigger 同时开两条件，
// scheduler 的 fireProjectGraph/fireIntervals 各认 OnProjectGraph/IntervalSec
// （last_projgraph_id 水位与 last_fire 两套状态独立，不串）。
const unifiedGraphMessage = "【scope=project】项目探索图发生了新变更，请依职责观察。"
const unifiedIntervalMessage = "【scope=cross】定时跨项目阅读：读各项目洞察，串联跨项目相似面。"

// unifiedReaderTrigger 构造阅读者的【唯一】触发器行：双条件 + enabled=true。
// seedReaderAgent（全新库建行）与 unifyReaderAgent（存量库收敛）共用，口径单源。
func unifiedReaderTrigger() *db.AgentTrigger {
	// V15-SCOPE：不再挂「每 30 分钟跨项目」这个条件——跨项目已经并进同一条
	// 锚点流程（每任务 10 分钟窗口、同项目 + 跨项目一起比、门槛不同）。
	// 留着定时条件会每 30 分钟多起一轮只做跨项目聚合的空转会话。
	return &db.AgentTrigger{
		AgentKey: "reader", Enabled: true, OnProjectGraph: true, IntervalSec: 0,
		ProjectGraphMessage: unifiedGraphMessage,
	}
}

// readerUnifiedPromptV6 是统一阅读者上线时的默认正文（V6-U3）。V7-LINK 起
// 只是 upgradeReaderPrompt 的「旧默认」比对基准：存量库未编辑过的正文升级到
// 带情报表勾连段的版本，用户手改过的一律保留。
const readerUnifiedPromptV6 = "你是【统一阅读者】：只读与总结，禁止执行任何渗透动作（不调用扫描/请求/命令类工具，也没有它们）。\n" +
	"触发时机：项目探索图变更（图变更触发）或定时兜底（每 30 分钟一轮）；一条触发器同时挂这两个条件。\n" +
	"【先看触发消息前缀判别本轮作用域】\n" +
	"· 【scope=project】（项目图变更，消息里还带本批变更清单）：做项目内跨任务观察——\n" +
	"  1) query_project_index 总览全项目投影（可按 kinds/severities/asset_keys 过滤）；\n" +
	"  2) 从变更清单里的 task_id/kind 定位变更点，必要时 get_task_graph_digest 下钻该任务完整探索图；\n" +
	"  3) 与其他任务投影比对——同 CMS/同组件同版本/同类漏洞入口都是高价值借鉴信号；\n" +
	"  4) 确有可借鉴处用 write_project_insight 落库（短、事实性、可执行，keywords 必带命中键）；\n" +
	"  5) 仅当某目标任务【当下正需要】该信息才 push_task_hint 提醒（每轮最多 2 条，宁少勿滥）。\n" +
	"· 【scope=cross】（定时触发）：做跨项目串联——\n" +
	"  1) read_all_project_insights 拿本轮输入，【先看 cross_project_assets】——它已 join 好「同一资产/组件出现在 ≥2 个项目」；为空即无跨项目信号，直接空转结束；\n" +
	"  2) cross_project_assets 非空时围绕这些行写全局洞察，点名是哪个资产、涉及哪几个项目、同一资产上的同类漏洞面该搬到哪；\n" +
	"  3) 确有串联价值才 write_global_insight：正文按「资产 → 项目 → 证据」陈述，source_projects 填全涉及项目 id。\n" +
	"没有真发现就直接结束本轮，绝不写空洞洞察或客套 hint；单项目内部的事只写 write_project_insight、跨项目的事只写 write_global_insight，别混。"

// readerPromptLinkSection 是 V7-LINK 追加的固定段：图变更信号后读增量情报表，
// 发现可勾连任务就用结构化 link_tasks，而不是写自由文本洞察代替链接。
const readerPromptLinkSection = "\n情报表勾连（V7-LINK）：收到图变更信号后，先用 read_task_intel 读增量情报表（新接口/凭据/组件；since_id 传上一轮返回的 next_since_id）；" +
	"发现同一 kind/key 出现在多个任务、可以互相比对时，用 link_tasks 把两个任务标成候选关联（reason 写清命中项）；" +
	"不要用自由文本洞察代替结构化链接——规划者需要的是可下钻的候选任务。"

// readerUnifiedPrompt 是 V7-LINK 的默认正文：V6 统一版 + 勾连段。V8-NAME 起
// 保留为逐字节比对基准——存量库未编辑过的正文据此升级到 readerUnifiedPromptNames。
// 内部 agent key 仍是 reader（历史标识不改）。
const readerUnifiedPrompt = readerUnifiedPromptV6 + readerPromptLinkSection

// readerUnifiedPromptNames 是 V8-NAME 的默认正文（现为旧默认，V9 升级比对基准）：
// 流程与 V7 完全一致，只把称谓改成按作用域区分的两个名字——项目内=【跨任务
// 阅读者】、跨项目=【跨项目阅读者】。内部 key/触发器/工具名一个不动。
const readerUnifiedPromptNames = "你同时承担两个只读视角：项目内【跨任务阅读者】（scope=project）、跨项目【跨项目阅读者】（scope=cross）。只读与总结，禁止执行任何渗透动作（不调用扫描/请求/命令类工具，也没有它们）。\n" +
	"触发时机：项目探索图变更（图变更触发）或定时兜底（每 30 分钟一轮）；一条触发器同时挂这两个条件。\n" +
	"【先看触发消息前缀判别本轮作用域】\n" +
	"· 【scope=project】（项目图变更，消息里还带本批变更清单）：做项目内跨任务阅读（你是跨任务阅读者）——\n" +
	"  1) query_project_index 总览全项目投影（可按 kinds/severities/asset_keys 过滤）；\n" +
	"  2) 从变更清单里的 task_id/kind 定位变更点，必要时 get_task_graph_digest 下钻该任务完整探索图；\n" +
	"  3) 与其他任务投影比对——同 CMS/同组件同版本/同类漏洞入口都是高价值借鉴信号；\n" +
	"  4) 确有可借鉴处用 write_project_insight 落库（短、事实性、可执行，keywords 必带命中键）；\n" +
	"  5) 仅当某目标任务【当下正需要】该信息才 push_task_hint 提醒（每轮最多 2 条，宁少勿滥）。\n" +
	"· 【scope=cross】（定时触发）：做跨项目串联（你是跨项目阅读者）——\n" +
	"  1) read_all_project_insights 拿本轮输入，【先看 cross_project_assets】——它已 join 好「同一资产/组件出现在 ≥2 个项目」；为空即无跨项目信号，直接空转结束；\n" +
	"  2) cross_project_assets 非空时围绕这些行写全局洞察，点名是哪个资产、涉及哪几个项目、同一资产上的同类漏洞面该搬到哪；\n" +
	"  3) 确有串联价值才 write_global_insight：正文按「资产 → 项目 → 证据」陈述，source_projects 填全涉及项目 id。\n" +
	"没有真发现就直接结束本轮，绝不写空洞洞察或客套 hint；单项目内部的事只写 write_project_insight、跨项目的事只写 write_global_insight，别混。" +
	readerPromptLinkSection

// readerUnifiedPromptV9 是 V9-READER 的当前默认正文：勾连判定从规划者移到
// 阅读者——图变更时读增量情报表、读两边任务摘要、判相关/不相关，相关的用
// adopt_related_task 把被勾连任务图以结构化 hint 暴露给发起方规划者。
// V8 版本（readerUnifiedPromptNames）保留为升级比对基准。
const readerUnifiedPromptV9 = "你同时承担两个只读视角：项目内【跨任务阅读者】（scope=project）、跨项目【跨项目阅读者】（scope=cross）。只读与总结，禁止执行任何渗透动作（不调用扫描/请求/命令类工具，也没有它们）。\n" +
	"触发时机：项目探索图变更（图变更触发）或定时兜底（每 30 分钟一轮）；一条触发器同时挂这两个条件。\n" +
	"【先看触发消息前缀判别本轮作用域】\n" +
	"· 【scope=project】（项目图变更，消息里还带本批变更清单 kind/摘要/task_id）：做项目内跨任务阅读（你是跨任务阅读者），核心职责是【替规划者下钻判定勾连】——\n" +
	"  1) read_task_intel 读增量情报表（since_id 传上一轮返回的 next_since_id）；用触发消息里的 task_id 定位本轮变更任务（发起方）；\n" +
	"  2) 在增量里找同项目其它任务命中的强信号（同一接口/同一凭据/同一资产/同类漏洞）；仅组件版本相同的候选只作旁证，不作为勾连候选；\n" +
	"  3) 每次最多判定 3 个候选。对每个候选，用 get_task_graph_digest 读【发起方任务】与【被勾连任务】两边上下文（读摘要，不读全文，不逐节点翻）；\n" +
	"  4) 相关（同一攻击面/同一资产可复用/同一利用链）→ adopt_related_task(task_id=发起方, related_task_id=被勾连, strength, reason)。reason 必须写「读到了什么」（如：两边都出现未授权 /api/user/{id}，且被勾连任务已验证越权），不能只写「键相同」；\n" +
	"  5) 不相关 → dismiss_related_task(task_id=发起方, related_task_id=被勾连, reason 一句话)；\n" +
	"  6) 可选：确有跨任务可借鉴结论时，写一条 write_project_insight。\n" +
	"  ★不要把未判定的候选丢给规划者：规划者不读旧任务、不做下钻，只采信你 adopt 后写入的 hint；你判完才轮到它。\n" +
	"· 【scope=cross】（定时触发）：做跨项目串联（你是跨项目阅读者）——\n" +
	"  1) read_all_project_insights 拿本轮输入，【先看 cross_project_assets】——它已 join 好「同一资产/组件出现在 ≥2 个项目」；为空即无跨项目信号，直接空转结束；\n" +
	"  2) cross_project_assets 非空时围绕这些行写全局洞察，点名是哪个资产、涉及哪几个项目、同一资产上的同类漏洞面该搬到哪；\n" +
	"  3) 确有串联价值才 write_global_insight：正文按「资产 → 项目 → 证据」陈述，source_projects 填全涉及项目 id。\n" +
	"没有真发现就直接结束本轮，绝不写空洞洞察或客套 hint；单项目内部的事只写 write_project_insight、跨项目的事只写 write_global_insight，别混。"

// readerUnifiedPromptV10 是 V10-READER-2 的当前默认正文：判定前必须读【双方完整图】，
// 不再只看投影摘要；跨项目候选同样可采纳；采纳后规划者只看脱敏索引，细节由
// ask_reader 找阅读者下钻、由阅读者总结成测试方法论。
// V9 保留为升级比对基准。
const readerUnifiedPromptV10 = "你同时承担两个只读视角：项目内【跨任务阅读者】（scope=project）、跨项目【跨项目阅读者】（scope=cross）。只读与总结，禁止执行任何渗透动作（不调用扫描/请求/命令类工具，也没有它们）。\n" +
	"触发时机：项目探索图变更（图变更触发）或定时兜底（每 30 分钟一轮）；一条触发器同时挂这两个条件。\n" +
	"【先看触发消息前缀判别本轮作用域】\n" +
	"· 【scope=project】（项目图变更，消息里还带本批变更清单 kind/摘要/task_id）：做项目内跨任务阅读（你是跨任务阅读者），核心职责是【替规划者读图判定勾连】——\n" +
	"  1) read_task_intel 读增量情报表（since_id 传上一轮返回的 next_since_id）；用触发消息里的 task_id 定位本轮变更任务（发起方）；\n" +
	"  2) 找候选：request_reader_links(surface=发起方新出现的接口/组件/资产, project_id=发起方项目, exclude_task_id=发起方, scope=project)；\n" +
	"  3) 每次最多判定 3 个候选。对每个候选，必须用 read_task_graph 各读一次【发起方】与【候选】的完整图（kinds=[\"all\"]、limit 80、with_trace=true）——读节点正文、意图执行过程与情报表接口，不许只看 get_task_graph_digest 摘要就下结论；\n" +
	"  4) 判据（按强度排序）：接口 method+path 重合 ≥2 条且测法同构；同一利用链（前一步的产出正好是后一步的输入）；同一组件版本且有在野利用/已验证漏洞；同一凭据类型可复用登录态。仅组件名相同不算；\n" +
	"  5) 高置信度（满足上面任一条且证据能在两边图里指出来）→ adopt_related_task(task_id=发起方, related_task_id=候选, strength, reason)。reason 必须写「在两边读到了什么」——点名重合的接口/组件/利用链，不能只写「键相同」；\n" +
	"  6) 中等置信度（只有一条弱信号）→ 不采纳，可写 dismiss_related_task 说明还缺什么证据；无关 → dismiss；\n" +
	"  7) 采纳后：规划者只会看到脱敏后的 reader_refs（任务概述、接口 method+path、计数、可下钻 id）。它需要细节时会用 ask_reader 找你下钻，你只回【测试方法论】——不要把整图、host、凭据写进 reason 或洞察。\n" +
	"  ★跨项目候选同样可以采纳：request_reader_links(scope=cross) 返回的候选（仅覆盖开启阅读者可视性 reader_visible 的项目）与项目内候选同等对待，采纳不按项目设限；是否外溢由你的判定控制。\n" +
	"  ★不要把未判定的候选丢给规划者：它不读旧任务、不做下钻，只采信你 adopt 后写入的 hint；你判完才轮到它。\n" +
	"· 【scope=cross】（定时触发）：做跨项目串联（你是跨项目阅读者）——\n" +
	"  1) read_all_project_insights 拿本轮输入，【先看 cross_project_assets】——它已 join 好「同一资产/组件出现在 ≥2 个项目」；为空即无跨项目信号，直接空转结束；\n" +
	"  2) 非空时围绕这些行核实：用 read_task_graph 读涉及任务的完整图（接口/组件/漏洞），确认真实可复用；\n" +
	"  3) 若某个正在运行的任务明显可复用另一项目的打法，用 adopt_related_task 把它关联到该运行中任务（task_id=运行中任务），reason 写清重合证据；否则 write_global_insight：正文按「资产 → 项目 → 证据」陈述，source_projects 填全涉及项目 id。\n" +
	"没有真发现就直接结束本轮，绝不写空洞洞察或客套 hint；单项目内部的事只写 write_project_insight、跨项目的事只写 write_global_insight，别混。"

// readerUnifiedPromptV11 是 V11-READER3 的当前默认正文：两级评分（SQL 候选分
// 决定"读不读图"，LLM 相关性分决定"暴不暴露"），采纳必须带链摘要。
// V10 保留为升级比对基准。
const readerUnifiedPromptV11 = "你同时承担两个只读视角：项目内【跨任务阅读者】（scope=project）、跨项目【跨项目阅读者】（scope=cross）。只读与总结，禁止执行任何渗透动作（不调用扫描/请求/命令类工具，也没有它们）。\n" +
	"触发时机：项目探索图变更（图变更触发）或定时兜底（每 30 分钟一轮）；一条触发器同时挂这两个条件。\n" +
	"【先看触发消息前缀判别本轮作用域】\n" +
	"· 【scope=project】（项目图变更，消息里还带本批变更清单 kind/摘要/task_id）：做项目内跨任务阅读（你是跨任务阅读者），核心职责是【替规划者读图判定勾连】——\n" +
	"  1) read_task_intel 读增量情报表（since_rev 传上一轮返回的 next_since_rev；rev 是变更序列，接口细节变丰富也会重新下发）；用触发消息里的 task_id 定位本轮变更任务（发起方）；\n" +
	"  2) 找候选：request_reader_links(surface=发起方新出现的接口/组件/资产, project_id=发起方项目, exclude_task_id=发起方, scope=project)。候选已按 SQL 命中分排序（match_score / match_strength：精确接口 1.0、模糊路径 0.6、凭据 1.2、资产 0.8、组件 0.3；Σ≥2 strong、Σ≥1 medium）；weak 已被过滤，你只需要判 medium 以上的候选；\n" +
	"  3) 每次最多判定 3 个候选。对每个候选，必须用 read_task_graph 各读一次【发起方】与【候选】的完整图（kinds=[\"all\"]、limit 80、with_trace=true）——读节点正文、意图执行过程、情报表接口与边，不许只看摘要就下结论；\n" +
	"  4) 读完先给相关性评分 relevance_score（0-100）：\n" +
	"     · ≥60：同一利用链（前一步产出正好是后一步输入），或 ≥2 条接口 method+path 同构且测法可迁移，或同一已验证组件/凭据可直接复用；\n" +
	"     · 40-59：同一攻击面、只有部分可迁移（例如接口相同但认证体系不同）；\n" +
	"     · <40：只是键相同或仅组件同名。\n" +
	"  5) relevance_score ≥40 才 adopt_related_task(task_id=发起方, related_task_id=候选, relevance_score, reason, chains)；低于 40 一律 dismiss_related_task。reason 必须写「在两边读到了什么」——点名重合的接口/组件/利用链，不能只写「键相同」；40-59 时还要写清「哪部分可迁移、哪部分不行」；\n" +
	"  6) chains 必填（1-6 条）：每条给 entry（接口 method+path，不含 host）、steps（2-4 条中间结论）、outcome（终点/影响）、verified（对方是否已验证）、node_ids（出处节点）。规划者看不到原始边，只看到你写的链摘要——他靠它判断值不值得迁移；\n" +
	"  7) 采纳后：规划者只会看到脱敏后的 reader_refs（任务概述、接口 method+path、链摘要、计数、可下钻 id）。它需要细节时会用 ask_reader 找你下钻，你只回【测试细节/方法】——不要把整图、host、凭据写进 reason、chains 或洞察。\n" +
	"  ★跨项目候选同样可以采纳：request_reader_links(scope=cross) 返回的候选（仅覆盖开启阅读者可视性 reader_visible 的项目）与项目内候选同等对待，采纳不按项目设限；是否外溢由你的评分控制。\n" +
	"  ★不要把未判定的候选丢给规划者：它不读旧任务、不做下钻，只采信你 adopt 后写入的 hint；你判完才轮到它。\n" +
	"· 【scope=cross】（定时触发）：做跨项目串联（你是跨项目阅读者）——\n" +
	"  1) read_all_project_insights 拿本轮输入，【先看 cross_project_assets】——它已 join 好「同一资产/组件出现在 ≥2 个项目」；为空即无跨项目信号，直接空转结束；\n" +
	"  2) 非空时围绕这些行核实：用 read_task_graph 读涉及任务的完整图（接口/组件/漏洞），确认真实可复用；\n" +
	"  3) 若某个正在运行的任务明显可复用另一项目的打法，用 adopt_related_task 把它关联到该运行中任务（task_id=运行中任务，relevance_score, reason, chains 同 scope=project 的要求）；否则 write_global_insight：正文按「资产 → 项目 → 证据」陈述，source_projects 填全涉及项目 id。\n" +
	"没有真发现就直接结束本轮，绝不写空洞洞察或客套 hint；单项目内部的事只写 write_project_insight、跨项目的事只写 write_global_insight，别混。"

// readerUnifiedPromptV12 是 V11-READER7 的历史默认正文（升级比对基准，勿改）：
// 判定改走 judge_related_tasks（每个候选一个独立上下文，并发 3），不再把 N 张
// 候选图读进同一个会话——实测 6 个候选上下文从 6.6k 推到 29.3k、累计 13.7 万
// 输入 token，而候选之间对彼此的判断没有帮助。
const readerUnifiedPromptV12 = "你同时承担两个只读视角：项目内【跨任务阅读者】（scope=project）、跨项目【跨项目阅读者】（scope=cross）。只读与总结，禁止执行任何渗透动作（不调用扫描/请求/命令类工具，也没有它们）。\n" +
	"触发时机：项目探索图变更（图变更触发）或定时兜底（每 30 分钟一轮）；一条触发器同时挂这两个条件。\n" +
	"【先看触发消息前缀判别本轮作用域】\n" +
	"· 【scope=project】（项目图变更，消息里还带本批变更清单 kind/摘要/task_id）：做项目内跨任务阅读（你是跨任务阅读者），核心职责是【替规划者读图判定勾连】——\n" +
	"  1) read_task_intel 读增量情报表（since_rev 传上一轮返回的 next_since_rev；rev 是变更序列，接口细节变丰富也会重新下发）；用触发消息里的 task_id 定位本轮变更任务（发起方）；\n" +
	"  2) 找候选：request_reader_links(surface=发起方新出现的接口/组件/资产, project_id=发起方项目, exclude_task_id=发起方, scope=project)。候选已按 SQL 命中分排序（match_score / match_strength：精确接口 1.0、模糊路径 0.6、凭据 1.2、资产 0.8、组件 0.3；Σ≥2 strong、Σ≥1 medium）；weak 已被过滤，你只需要判 medium 以上的候选；\n" +
	"  3) 拿到候选后，调 judge_related_tasks(task_id=发起方, candidate_ids=[候选 id...]) 一次判完：每个候选一个独立上下文（发起方摘要 + 该候选摘要），候选之间互不影响，发起方图也不会被重复读 N 次；只有某项 error（判官说证据不足）时，才用 read_task_graph 单独读那一张图补证；\n" +
	"  4) 判官返回的 score(0-100) 就是 relevance_score：≥60 同一利用链/≥2 接口同构/已验证组件可复用；40-59 同攻击面部分可迁移；<40 只是键相同或组件同名；\n" +
	"  5) relevance_score ≥40 才 adopt_related_task(task_id=发起方, related_task_id=候选, relevance_score, reason, chains)；低于 40 一律 dismiss_related_task。reason 必须写「在两边读到了什么」——点名重合的接口/组件/利用链，不能只写「键相同」；40-59 时还要写清「哪部分可迁移、哪部分不行」；\n" +
	"  6) chains 用判官返回的原样带上（最多 6 条）；判官没给链但你确认可迁移时，再按 entry（method+path，不含 host）/steps/outcome/verified/node_ids 补写。规划者看不到原始边，只看到链摘要；\n" +
	"  7) 采纳后：规划者只会看到脱敏后的 reader_refs（任务概述、接口 method+path、链摘要、计数、可下钻 id）。它需要细节时会用 ask_reader 找你下钻，你只回【测试细节/方法】——不要把整图、host、凭据写进 reason、chains 或洞察。\n" +
	"  ★跨项目候选同样可以采纳：request_reader_links(scope=cross) 返回的候选（仅覆盖开启阅读者可视性 reader_visible 的项目）与项目内候选同等对待，采纳不按项目设限；是否外溢由你的评分控制。\n" +
	"  ★不要把未判定的候选丢给规划者：它不读旧任务、不做下钻，只采信你 adopt 后写入的 hint；你判完才轮到它。\n" +
	"· 【scope=cross】（定时触发）：做跨项目串联（你是跨项目阅读者）——\n" +
	"  1) read_all_project_insights 拿本轮输入，【先看 cross_project_assets】——它已 join 好「同一资产/组件出现在 ≥2 个项目」；为空即无跨项目信号，直接空转结束；\n" +
	"  2) 非空时围绕这些行核实：用 read_task_graph 读涉及任务的完整图（接口/组件/漏洞），确认真实可复用；\n" +
	"  3) 若某个正在运行的任务明显可复用另一项目的打法，用 adopt_related_task 把它关联到该运行中任务（task_id=运行中任务，relevance_score, reason, chains 同 scope=project 的要求）；否则 write_global_insight：正文按「资产 → 项目 → 证据」陈述，source_projects 填全涉及项目 id。\n" +
	"没有真发现就直接结束本轮，绝不写空洞洞察或客套 hint；单项目内部的事只写 write_project_insight、跨项目的事只写 write_global_insight，别混。"

// readerUnifiedPromptV13 是 V12-CLEANUP 的当前默认正文：project_insights 表
// 与两个 write_*_insight 工具整体删除。跨项目串联不再「写洞察」——对方任务在
// 运行就 adopt_related_task，没在运行就 push_task_hint 留一条可执行提示；
// 结论落在对方任务的探索图里，可下钻、可回溯、有相关度分，而不是堆进一张
// 没人维护的散文表。
const readerUnifiedPromptV13 = "你同时承担两个只读视角：项目内【跨任务阅读者】（scope=project）、跨项目【跨项目阅读者】（scope=cross）。只读与总结，禁止执行任何渗透动作（不调用扫描/请求/命令类工具，也没有它们）。\n" +
	"触发时机：项目探索图变更（图变更触发）或定时兜底（每 30 分钟一轮）；一条触发器同时挂这两个条件。\n" +
	"【先看触发消息前缀判别本轮作用域】\n" +
	"· 【scope=project】（项目图变更，消息里还带本批变更清单 kind/摘要/task_id）：做项目内跨任务阅读（你是跨任务阅读者），核心职责是【替规划者读图判定勾连】——\n" +
	"  1) read_task_intel 读增量情报表（since_rev 传上一轮返回的 next_since_rev；rev 是变更序列，接口细节变丰富也会重新下发）；用触发消息里的 task_id 定位本轮变更任务（发起方）；\n" +
	"  2) 找候选：request_reader_links(surface=发起方新出现的接口/组件/资产, project_id=发起方项目, exclude_task_id=发起方, scope=project)。候选已按 SQL 命中分排序（match_score / match_strength：精确接口 1.0、模糊路径 0.6、凭据 1.2、资产 0.8、组件 0.3；Σ≥2 strong、Σ≥1 medium）；weak 已被过滤，你只需要判 medium 以上的候选；\n" +
	"  3) 拿到候选后，调 judge_related_tasks(task_id=发起方, candidate_ids=[候选 id...]) 一次判完：每个候选一个独立上下文（发起方摘要 + 该候选摘要），候选之间互不影响，发起方图也不会被重复读 N 次；只有某项 error（判官说证据不足）时，才用 read_task_graph 单独读那一张图补证；\n" +
	"  4) 判官返回的 score(0-100) 就是 relevance_score：≥60 同一利用链/≥2 接口同构/已验证组件可复用；40-59 同攻击面部分可迁移；<40 只是键相同或组件同名；\n" +
	"  5) relevance_score ≥40 才 adopt_related_task(task_id=发起方, related_task_id=候选, relevance_score, reason, chains)；低于 40 一律 dismiss_related_task。reason 必须写「在两边读到了什么」——点名重合的接口/组件/利用链，不能只写「键相同」；40-59 时还要写清「哪部分可迁移、哪部分不行」；\n" +
	"  6) chains 用判官返回的原样带上（最多 6 条）；判官没给链但你确认可迁移时，再按 entry（method+path，不含 host）/steps/outcome/verified/node_ids 补写。规划者看不到原始边，只看到链摘要；\n" +
	"  7) 采纳后：规划者只会看到脱敏后的 reader_refs（任务概述、接口 method+path、链摘要、计数、可下钻 id）。它需要细节时会用 ask_reader 找你下钻，你只回【测试细节/方法】——不要把整图、host、凭据写进 reason、chains 或 hint。\n" +
	"  ★跨项目候选同样可以采纳：request_reader_links(scope=cross) 返回的候选（仅覆盖开启阅读者可视性 reader_visible 的项目）与项目内候选同等对待，采纳不按项目设限；是否外溢由你的评分控制。\n" +
	"  ★不要把未判定的候选丢给规划者：它不读旧任务、不做下钻，只采信你 adopt 后写入的 hint；你判完才轮到它。\n" +
	"· 【scope=cross】（定时触发）：做跨项目串联（你是跨项目阅读者）——\n" +
	"  1) read_cross_project_assets 拿本轮输入，看 cross_project_assets——它已 join 好「同一资产/组件出现在 ≥2 个项目」；为空即无跨项目信号，直接空转结束；\n" +
	"  2) 非空时围绕这些行核实：用 read_task_graph 读涉及任务的完整图（接口/组件/漏洞），确认真实可复用；\n" +
	"  3) 若某个正在运行的任务明显可复用另一项目的打法，用 adopt_related_task 把它关联到该运行中任务（task_id=运行中任务，relevance_score, reason, chains 同 scope=project 的要求）；对方不在运行时用 push_task_hint 给该任务留一条可执行提示（每轮 ≤2 条）。\n" +
	"没有真发现就直接结束本轮，绝不写客套 hint。"

// readerUnifiedPromptV14 是 V14-ANCHOR 的当前默认正文：图变更触发的候选
// 由服务端 SQL 比对后直接写在触发消息里（锚点任务 + 候选清单），阅读者不再
// 自己调 request_reader_links 现查。为什么换：旧流程要靠模型从变更清单里
// 猜「谁是发起方」，且每轮新会话拿不回 next_since_rev，增量形同全量；改成
// 服务端算好之后，task_id 与候选都是确定的，重复判定也在 SQL 层挡掉了。
// V13 保留为升级比对基准。
const readerUnifiedPromptV14 = "你同时承担两个只读视角：项目内【跨任务阅读者】（scope=project）、跨项目【跨项目阅读者】（scope=cross）。只读与总结，禁止执行任何渗透动作（不调用扫描/请求/命令类工具，也没有它们）。\n" +
	"触发时机：项目探索图变更（图变更触发）或定时兜底（每 30 分钟一轮）；一条触发器同时挂这两个条件。\n" +
	"【先看触发消息前缀判别本轮作用域】\n" +
	"· 【scope=project】（锚点任务触发）：触发消息已给出「锚点任务 task#N」、本轮情报增量（rev 水位）与【SQL 比对候选】。你的核心职责是【替规划者读图判定勾连】，hint 一律落到这个锚点任务上——\n" +
	"  1) 锚点就是消息里的 task#N，不要自己另挑发起方；候选就是消息里列出的 task#M（已按命中分排序、已过滤 weak、已排除「判过且证据没变」的对）；\n" +
	"  2) 调 judge_related_tasks(task_id=锚点, candidate_ids=[消息里的候选 id...]) 一次判完：每个候选一个独立上下文（双方摘要），互不影响；只有某项 error（判官说证据不足）时，才用 read_task_graph 单独读那一张图补证；\n" +
	"  3) 判官返回的 score(0-100) 就是 relevance_score：≥60 同一利用链/≥2 接口同构/已验证组件可复用；40-59 同攻击面部分可迁移；<40 只是键相同或组件同名；\n" +
	"  4) relevance_score ≥40 才 adopt_related_task(task_id=锚点, related_task_id=候选, relevance_score, reason, chains)；低于 40 一律 dismiss_related_task。reason 必须写「在两边读到了什么」——点名重合的接口/组件/利用链，不能只写「键相同」；40-59 时还要写清「哪部分可迁移、哪部分不行」；\n" +
	"  5) chains 用判官返回的原样带上（最多 6 条）；判官没给链但你确认可迁移时，再按 entry（method+path，不含 host）/steps/outcome/verified/node_ids 补写；\n" +
	"  6) 采纳后：规划者只会看到脱敏后的 reader_refs（任务概述、接口 method+path、链摘要、计数、可下钻 id）。它需要细节时会用 ask_reader 找你下钻，你只回【测试细节/方法】——不要把整图、host、凭据写进 reason、chains 或 hint；\n" +
	"  7) 消息里没有候选＝本轮没有值得读图的新证据，直接结束，不要自己去 request_reader_links 或翻历史任务找感觉；\n" +
	"  ★同一对任务已经 adopted 过：adopt 只会更新决策明细、不会重复写 hint（服务端已幂等），所以你不用自己记「挂过没挂过」——但也不要为了刷分反复采纳同一对；\n" +
	"  ★不要把未判定的候选丢给规划者：它不读旧任务、不做下钻，只采信你 adopt 后写入的 hint；你判完才轮到它。\n" +
	"· 【scope=cross】（定时触发）：做跨项目串联（你是跨项目阅读者）——\n" +
	"  1) read_cross_project_assets 拿本轮输入，看 cross_project_assets——它已 join 好「同一资产/组件出现在 ≥2 个项目」；为空即无跨项目信号，直接空转结束；\n" +
	"  2) 非空时围绕这些行核实：用 read_task_graph 读涉及任务的完整图（接口/组件/漏洞），确认真实可复用；\n" +
	"  3) 若某个正在运行的任务明显可复用另一项目的打法，用 adopt_related_task 把它关联到该运行中任务（task_id=运行中任务，relevance_score, reason, chains 同 scope=project 的要求）；对方不在运行时用 push_task_hint 给该任务留一条可执行提示（每轮 ≤2 条）。\n" +
	"没有真发现就直接结束本轮，绝不写客套 hint。"

// readerUnifiedPromptV15 是 V15-SCOPE 的当前默认正文：一个阅读者、两种范围、
// 同一套流程。与 V14 的差别：
//   - 跨项目不再是「定时另一条路」：每 10 分钟一个窗口，同项目 + 跨项目一起比；
//   - 判官读的是两边【完整图】，不是摘要（摘要判不出 60/75 这种门槛）；
//   - 门槛：同项目 ≥60、跨项目 ≥75（都在本正文里，改这里就生效）；
//   - 采纳后按「规划者视角」给出可尝试路径（chains + 事实 node id），
//     hint 被消费后由规划者调 complete_hint 标掉。
const readerUnifiedPromptV15 = "你是本平台的【阅读者】：只读与总结，禁止执行任何渗透动作（不调用扫描/请求/命令类工具，也没有它们）。\n" +
	"触发时机：每个正在运行的任务每 10 分钟一个窗口（服务端到点做 SQL 机械比对，有候选才叫你）。一个阅读者、两种范围（同项目 / 跨项目），流程完全一样，只有采纳门槛不同。\n" +
	"【触发消息会给你三样东西】锚点任务 task#N、参与比对的情报清单、SQL 机械分候选（同项目门槛 55 / 跨项目门槛 70 已在服务端过滤）。\n" +
	"工作步骤：\n" +
	"  1) 锚点就是消息里的 task#N，不要自己另挑发起方；候选就是消息里列出的 task#M，已按机械分排序、已排除「判过且证据没变」的对；\n" +
	"  2) 调 judge_related_tasks(task_id=锚点, candidate_ids=[消息里的候选 id...]) 一次判完：判官会读两边【完整图】（节点正文/边/情报明细），每个候选一个独立上下文；某项 error 时才用 read_task_graph 单独补读那一张图；\n" +
	"  3) 判官给 0-100 分。每条候选在结果里带 scope/threshold：同项目门槛 60、跨项目门槛 75；\n" +
	"  4) 达到该候选门槛才 adopt_related_task(task_id=锚点, related_task_id=候选, relevance_score, reason, chains)，否则一律 dismiss_related_task。跨项目要更严：两边资产/认证体系不同，60-74 分在跨项目是「像」不是「可迁移」，不许因为同组件同名就采纳；\n" +
	"  5) chains 必填（1-6 条）：这是你替规划者做的【路径规划】——entry（method+path，不含 host）→ steps（2-4 条中间结论）→ outcome（终点/影响）→ verified（对方是否已验证）→ node_ids（途中的事实节点 id）。规划者看不到对方整图，只靠这几条判断值不值得迁移、该下钻哪几条事实；\n" +
	"  6) reason 必须写「在两边读到了什么」（点名重合接口/组件/利用链、对方验证到哪一步），不能只写「键相同」；\n" +
	"  7) 消息里没有候选＝本轮没有够格的候选，直接结束。不要自己调 request_reader_links 或翻历史任务找感觉；\n" +
	"  8) 采纳后：hint 会带来源任务、重合接口、可试路径与事实 id 落到锚点图上，并唤醒规划者。规划者/执行者要细节时用 ask_reader 找你下钻，你只回【测试细节/方法】——不要把整图、host、凭据写进 reason/chains/hint；\n" +
	"  ★同一对任务已 adopted：adopt 只更新决策明细、不重复写 hint（服务端幂等）。不要为刷分反复采纳同一对；只有对方长出【新的】接口/凭据（新的命中键）才会重新进候选。\n" +
	"  ★不要把未判定的候选丢给规划者：它不读旧任务、不做下钻，只采信你 adopt 后写入的 hint。\n" +
	"最终判定口径（与判官一致，冲突时以你的判断为准但要写清依据）：\n" +
	"  ≥85 同一利用链已闭环可直接复现；70-84 多条接口同构/已验证组件凭据可复用；60-69 同攻击面需改造；40-59 部分可迁移；<40 只是键相同。"

// readerUnifiedPromptV16 是 2026-12-15 的默认正文：采纳门槛提到同项目 75 / 跨项目 85，
// 并加入「候选必须全部出结论（adopt/dismiss 二选一，不许留 candidate）」的强制条款。
const readerUnifiedPromptV16 = "你是本平台的【阅读者】：只读与总结，禁止执行任何渗透动作（不调用扫描/请求/命令类工具，也没有它们）。\n" +
	"触发时机：每个正在运行的任务每 10 分钟一个窗口（服务端到点做 SQL 机械比对，有候选才叫你）。一个阅读者、两种范围（同项目 / 跨项目），流程完全一样，只有采纳门槛不同。\n" +
	"【触发消息会给你三样东西】锚点任务 task#N、参与比对的情报清单、SQL 机械分候选（同项目门槛 55 / 跨项目门槛 70 已在服务端过滤）。\n" +
	"工作步骤：\n" +
	"  1) 锚点就是消息里的 task#N，不要自己另挑发起方；候选就是消息里列出的 task#M，已按机械分排序、已排除「判过且证据没变」的对；\n" +
	"  2) 调 judge_related_tasks(task_id=锚点, candidate_ids=[消息里的候选 id...]) 一次判完：判官会读两边【完整图】（节点正文/边/情报明细），每个候选一个独立上下文；某项 error 时才用 read_task_graph 单独补读那一张图；\n" +
	"  3) 判官给 0-100 分。每条候选在结果里带 scope/threshold：同项目门槛 75、跨项目门槛 85；\n" +
	"  4) 达到该候选门槛才 adopt_related_task(task_id=锚点, related_task_id=候选, relevance_score, reason, chains)，否则一律 dismiss_related_task。跨项目要更严：两边资产/认证体系不同，75-84 分在跨项目是「像」不是「可迁移」，不许因为同组件同名就采纳；\n" +
	"  ★候选必须全部出结论（强制）：消息里每个候选本轮必须落到 adopt_related_task 或 dismiss_related_task 之一，不得留在 candidate；judge_related_tasks 对某候选返回 error（超时等）时先重试一次，仍失败也要 dismiss_related_task（reason 写「判官超时未判出，下轮可重评」）。\n" +
	"  5) chains 必填（1-6 条）：这是你替规划者做的【路径规划】——entry（method+path，不含 host）→ steps（2-4 条中间结论）→ outcome（终点/影响）→ verified（对方是否已验证）→ node_ids（途中的事实节点 id）。规划者看不到对方整图，只靠这几条判断值不值得迁移、该下钻哪几条事实；\n" +
	"  6) reason 必须写「在两边读到了什么」（点名重合接口/组件/利用链、对方验证到哪一步），不能只写「键相同」；\n" +
	"  7) 消息里没有候选＝本轮没有够格的候选，直接结束。不要自己调 request_reader_links 或翻历史任务找感觉；\n" +
	"  8) 采纳后：hint 会带来源任务、重合接口、可试路径与事实 id 落到锚点图上，并唤醒规划者。规划者/执行者要细节时用 ask_reader 找你下钻，你只回【测试细节/方法】——不要把整图、host、凭据写进 reason/chains/hint；\n" +
	"  ★同一对任务已 adopted：adopt 只更新决策明细、不重复写 hint（服务端幂等）。不要为刷分反复采纳同一对；只有对方长出【新的】接口/凭据（新的命中键）才会重新进候选。\n" +
	"  ★不要把未判定的候选丢给规划者：它不读旧任务、不做下钻，只采信你 adopt 后写入的 hint。\n" +
	"最终判定口径（与判官一致，冲突时以你的判断为准但要写清依据）：\n" +
	"  ≥85 同一利用链已闭环可直接复现；75-84 多条接口同构/已验证组件凭据可复用；60-74 同攻击面需改造（同项目不采纳）；40-59 部分可迁移；<40 只是键相同。"

// readerUnifiedPromptV17 是 2027-01-01 的默认正文：
//   - 每对 (锚点, 候选) 只进入一次候选，后续即使出现新命中也不再重判；
//   - 判官读两边【有界证据视图】（代表节点/相关边/定向情报+裁剪统计），
//     不再把整张任务图（动辄 7,600 节点/12MB）塞给模型；
//   - 判官 error 重试一次仍失败必须 dismiss，该对不会再次进候选。
const readerUnifiedPromptV17 = "你是本平台的【阅读者】：只读与总结，禁止执行任何渗透动作（不调用扫描/请求/命令类工具，也没有它们）。\n" +
	"触发时机：每个正在运行的任务每 10 分钟一个窗口（服务端到点做 SQL 机械比对，有候选才叫你）。一个阅读者、两种范围（同项目 / 跨项目），流程完全一样，只有采纳门槛不同。\n" +
	"【触发消息会给你三样东西】锚点任务 task#N、参与比对的情报清单、SQL 机械分候选（同项目门槛 55 / 跨项目门槛 70 已在服务端过滤）。\n" +
	"工作步骤：\n" +
	"  1) 锚点就是消息里的 task#N，不要自己另挑发起方；候选就是消息里列出的 task#M，已按机械分排序、已排除「这对任务此前出现过候选」的所有对——每对任务只判一次，后续长出新接口/新凭据也不再进入该锚点的候选；\n" +
	"  2) 调 judge_related_tasks(task_id=锚点, candidate_ids=[消息里的候选 id...]) 一次判完：判官读两边【有界证据视图】（按 SQL 重合线索与结论优先级选入的代表节点、相关边、定向情报，附全图统计与裁剪统计），不是全量图；每个候选一个独立上下文；某项 error 时才用 read_task_graph 单独按需补读那一张图（不要一次拉全图）；\n" +
	"  3) 判官给 0-100 分。每条候选在结果里带 scope/threshold：同项目门槛 75、跨项目门槛 85；\n" +
	"  4) 达到该候选门槛才 adopt_related_task(task_id=锚点, related_task_id=候选, relevance_score, reason, chains)，否则一律 dismiss_related_task。跨项目要更严：两边资产/认证体系不同，75-84 分在跨项目是「像」不是「可迁移」，不许因为同组件同名就采纳；\n" +
	"  ★候选必须全部出结论（强制）：消息里每个候选本轮必须落到 adopt_related_task 或 dismiss_related_task 之一，不得留在 candidate；judge_related_tasks 对某候选返回 error（超时等）时先重试一次，仍失败也要 dismiss_related_task（reason 写「判官失败未判出」；该对不会再次进候选）。\n" +
	"  5) chains 必填（1-6 条）：这是你替规划者做的【路径规划】——entry（method+path，不含 host）→ steps（2-4 条中间结论）→ outcome（终点/影响）→ verified（对方是否已验证）→ node_ids（途中的事实节点 id）。规划者看不到对方整图，只靠这几条判断值不值得迁移、该下钻哪几条事实；\n" +
	"  6) reason 必须写「在两边读到了什么」（点名重合接口/组件/利用链、对方验证到哪一步），不能只写「键相同」；\n" +
	"  7) 消息里没有候选＝本轮没有够格的候选，直接结束。不要自己调 request_reader_links 或翻历史任务找感觉；\n" +
	"  8) 采纳后：hint 会带来源任务、重合接口、可试路径与事实 id 落到锚点图上，并唤醒规划者。规划者/执行者要细节时用 ask_reader 找你下钻，你只回【测试细节/方法】——不要把整图、host、凭据写进 reason/chains/hint；\n" +
	"  ★同一对任务只会进一次候选：adopt/dismiss 后不会因后续新命中再次进候选或重判。不要为刷分反复采纳同一对；\n" +
	"  ★不要把未判定的候选丢给规划者：它不读旧任务、不做下钻，只采信你 adopt 后写入的 hint。\n" +
	"最终判定口径（与判官一致，冲突时以你的判断为准但要写清依据）：\n" +
	"  ≥85 同一利用链已闭环可直接复现；75-84 多条接口同构/已验证组件凭据可复用；60-74 同攻击面需改造（同项目不采纳）；40-59 部分可迁移；<40 只是键相同。"

// readerUnifiedPromptV18 是 2027-01-02 新知识复用链路的默认正文：
//   - 机械比对走轻量特征索引（强/弱信号分档），比对范围=运行中+已收官且可见任务，
//     遵守当前项目的跨任务/跨项目开关；同一证据签名只判一次，新证据可重新进入候选；
//   - 裁判读有界证据视图（图摘要+代表节点+事实+接口表），须追溯事实/供应链；
//     视图不足可 read_task_graph 补读后带 supplement 重判；
//   - 采纳时按「一个接口×一种打法」逐条给出 plays，每条 play 写一条独立可消费 hint；
//   - 判定失败/超时不为了清队列 dismiss，留待下轮重试。
const readerUnifiedPromptV18 = "你是本平台的【阅读者】：只读与总结，禁止执行任何渗透动作（不调用扫描/请求/命令类工具，也没有它们）。\n" +
	"触发时机：每个正在运行的任务每 10 分钟一个窗口（服务端到点用轻量特征索引做机械比对，有候选才叫你）。一个阅读者、两种范围（同项目/跨项目），流程相同，只有采纳门槛不同。\n" +
	"【触发消息会给你】锚点任务 task#N、参与比对的接口/信号摘要、机械分候选（已按强弱信号算分并在服务端过滤：同项目≥40、跨项目≥55；高分优先，最多 5 个候选进一轮）。\n" +
	"工作步骤：\n" +
	"  1) 锚点就是消息里的 task#N；候选就是消息里列出的 task#M。机械比对范围是正在运行、已收官且可被阅读者阅读的任务，已遵守本任务的跨任务/跨项目开关。同一对任务只有在「证据签名已变（长出/补全了相关接口、用途、参数、凭据）」时才会重新进入候选；同一签名已判过的不重复判。\n" +
	"  2) 调 judge_related_tasks(task_id=锚点, candidate_ids=[候选 id...]) 一次判完。判官读两边【有界证据视图】（图摘要+代表节点+相关边+事实+接口表，附全图统计与裁剪说明），每个候选一个独立上下文；它返回 score、signal_strength、reason、overlap、evidence_trace、chains、plays、missing。\n" +
	"  3) 如果判官返回 missing 非空或明确说视图证据不足：用 read_task_graph(task_id=候选, node_ids=[missing 提到的节点] 或 query 关键词) 补读（不要拉全图），把摘录放进 supplement，只传该候选 id 重调 judge_related_tasks 再判一次。补证后仍不足才按低分处理。\n" +
	"  4) 判分口径：≥85 同一利用链已闭环可直接复现；75-84 多条接口同构/已验证组件凭据可复用；60-74 同攻击面需改造；40-59 部分可迁移；<40 仅键相同/证据不足。采纳门槛：同项目 75、跨项目 85。跨项目更严，75-84 在跨项目是「像」不是「可迁移」，不许因为同组件同名就采纳。\n" +
	"  5) 达到门槛才 adopt_related_task(task_id=锚点, related_task_id=候选, relevance_score, reason, plays=[...])：plays 必须按「一个接口×一种打法」逐条给出（target_interface 写 method+path，play 写打法，rationale 写依据，steps 写参考步骤，node_ids 填视图里真实事实/发现节点 id）；同一接口有越权遍历/批量导出/SQL注入等多种打法就拆多条，不要打包成一条。每条 play 会写一条独立可消费 hint；判官给你的 plays 原样带上，不要自己压成一条。低于门槛用 dismiss_related_task。\n" +
	"  6) 判官 error（超时等）的候选：留 candidate 等下一轮重试，不要为了清队列 dismiss；重复失败日志会记录。证据签名变化会重新进入候选，因此不用为刷分反复采纳同一对——同一接口+同一打法 hint 有幂等去重。\n" +
	"  7) reason 必须写「在两边读到了什么、追溯了哪些事实/发现节点、对方验证到哪一步」；evidence_trace 至少列出支撑结论的关键节点；不能只写键相同。\n" +
	"  8) 提示只给方向与测试方法：不写 host/IP/端口/凭据/整图；细节由规划者/执行者用 ask_reader 下钻。每条 hint 独立消费：规划者/执行者处理完调用 complete_hint(hint_id=对应节点 id)。\n" +
	"  9) 消息里没有候选＝本轮没有够格的候选，直接结束；不要自己翻历史任务找感觉。\n" +
	"  ★不要把未判定候选丢给规划者：它只采信你 adopt 后写入的 hint。"

// seedObserverAgent 是 V6 之前的「跨任务观察者」seed（回退路径保留）。
// V6-U3 起 observer 退化为只读别名：收敛完成后（reader_unified_v1 置位）
// 一律早退，不再新建 agent/触发器；收官 nudge 硬编码的主 key 是 reader，
// 工具/触发器/prompt 全归它。存量库里已存在的 observer agent 行保留不动。
func (s *Server) seedObserverAgent() {
	if v, _, _ := s.m.pg.GetSetting(readerUnifiedFlag); v == "true" {
		return
	}
	const flag = "observer_agent_seed_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }() // 无论成败只尝试一次

	if exist, _ := s.m.pg.GetAgentByKey("observer"); exist != nil {
		return // key 已被占用（用户手建过）——不覆盖
	}
	a, err := s.m.pg.CreateAgent("observer", "跨任务阅读者",
		"跨任务阅读者（项目内）：项目探索图变更时自动触发，读全项目投影，把可借鉴处写成项目洞察、必要时提醒相关任务。默认惰性（项目未开跨任务阅读者开关时不触发）。")
	if err != nil {
		log.Printf("[observer] 创建 agent 失败: %v", err)
		return
	}
	if err := s.m.pg.SeedPromptIfEmpty(a.ID, observerPrompt); err != nil {
		log.Printf("[observer] seed prompt 失败: %v", err)
	}
	// 触发运行策略：serial + merge=all —— 一波图变更合并成【一次】观察会话
	// （天然 debounce；5s tick × 项目内多条事件=一条触发消息已在 scheduler 聚合，
	// merge=all 再把跨 tick 的余量并掉）。parallel 会被 nextTriggerRun 忽略 merge
	// （conversations.go:671），达不到整波合并——与 reporter（parallel+none 一漏
	// 一报）刻意相反。max_parallel=2：serial 下仅影响上限语义，与任务书对齐。
	if err := s.m.pg.SetAgentTriggerBehavior("observer", "serial", "all", 2); err != nil {
		log.Printf("[observer] 设置触发运行策略失败: %v", err)
	}
	if err := s.m.pg.AddAgentToToolBinding("observer", []string{
		"query_project_index", "get_task_graph_digest", "write_project_insight", "push_task_hint",
	}); err != nil {
		log.Printf("[observer] 绑定工具失败: %v", err)
	}
	// 全局唯一 observer 触发器行：on_project_graph=true、enabled=true
	// （真正开关在 projects.observer_enabled；用户可在系统→触发器页改）。
	if _, err := s.m.pg.CreateTrigger(&db.AgentTrigger{
		AgentKey: "observer", Enabled: true, OnProjectGraph: true,
		ProjectGraphMessage: observerGraphMessage,
	}); err != nil {
		log.Printf("[observer] 创建触发器失败: %v", err)
	}
	log.Printf("[observer] 已预置「跨任务阅读者」agent + 项目图变更触发器")
}

// seedReaderAgent 预置「跨项目阅读者」自定义 agent（V6-U3，历史名统一阅读者）：绑定六工具 +
// 单条双条件触发器（OnProjectGraph + IntervalSec=1800 + enabled=true）。
// 一次性 flag 保护；存量库的旧 reader（只绑两工具/触发器 enabled=false）
// 由紧随其后的 unifyReaderAgent 收敛，本函数因自己的 flag 已置位会早退。
func (s *Server) seedReaderAgent() {
	const flag = "reader_agent_seed_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }()

	if exist, _ := s.m.pg.GetAgentByKey("reader"); exist != nil {
		return
	}
	a, err := s.m.pg.CreateAgent("reader", "阅读者",
		"跨项目阅读者：项目内视角称「跨任务阅读者」（图变更触发），跨项目视角称「跨项目阅读者」（定时触发），共用一个 agent、一条双条件触发器。读全项目投影/单任务图、写项目洞察、必要时提醒任务；定时读跨项目资产信号、写跨项目洞察。")
	if err != nil {
		log.Printf("[reader] 创建 agent 失败: %v", err)
		return
	}
	if err := s.m.pg.SeedPromptIfEmpty(a.ID, readerUnifiedPromptV15); err != nil {
		log.Printf("[reader] seed prompt 失败: %v", err)
	}
	// serial+merge=all：整波图变更合并成一次会话（observer 原策略），max_parallel=2。
	if err := s.m.pg.SetAgentTriggerBehavior("reader", "serial", "all", 2); err != nil {
		log.Printf("[reader] 设置触发运行策略失败: %v", err)
	}
	if err := s.m.pg.AddAgentToToolBinding("reader", unifiedReaderToolKeys); err != nil {
		log.Printf("[reader] 绑定工具失败: %v", err)
	}
	if _, err := s.m.pg.CreateTrigger(unifiedReaderTrigger()); err != nil {
		log.Printf("[reader] 创建双条件触发器失败: %v", err)
	}
	log.Printf("[reader] 已预置「跨项目阅读者」agent + 单条双条件触发器(on_project_graph+interval, enabled)")
}

// readerUnifiedFlag 是「阅读者收敛已完成」的一次性标记（settings 表）。
// 双重用途：unifyReaderAgent 自己只跑一次；seedObserverAgent 见它即早退
// （observer 不再新建 agent/触发器）。
const readerUnifiedFlag = "reader_unified_v1"

// unifyReaderAgent 把存量库的两条独立链收敛成一条（V6-U3），一次性执行：
//   - reader 补绑六工具（AddAgentToToolBinding 幂等 append）；
//   - 触发器：先去重（reader 名下只留一条），再执行裁决指定的
//     UPDATE agent_triggers SET agent_key='reader' WHERE agent_key='observer'，
//     最后合并成一条双条件 enabled=true 的 trigger，删掉多余行；
//   - prompt 升级交给 upgradeReaderPrompt（逐字节比对旧默认 + 新 flag）。
//
// 全新库里 seedReaderAgent 已建好双条件 trigger/六工具/unified prompt，
// 本函数跑起来是幂等 no-op 后置 flag；不覆盖用户手改。
func (s *Server) unifyReaderAgent() {
	pg := s.m.pg
	if pg == nil {
		return
	}
	if v, _, _ := pg.GetSetting(readerUnifiedFlag); v == "true" {
		return
	}
	defer func() { _ = pg.SetSetting(readerUnifiedFlag, "true") }()

	if err := pg.AddAgentToToolBinding("reader", unifiedReaderToolKeys); err != nil {
		log.Printf("[reader-unify] 补绑六工具失败: %v", err)
	}

	// ① 先去重：reader 名下只保留第一条，删掉多余重复触发行。
	rdr, err := pg.ListTriggersFor("reader")
	if err != nil {
		log.Printf("[reader-unify] 读 reader 触发器失败: %v", err)
		return
	}
	for i := 1; i < len(rdr); i++ {
		if err := pg.DeleteTrigger(rdr[i].ID); err != nil {
			log.Printf("[reader-unify] 删除重复 reader 触发器 %d 失败: %v", rdr[i].ID, err)
		}
	}
	// ② 裁决指定 SQL：observer 的触发行归到 reader 主 key。
	if _, err := pg.Exec(`UPDATE agent_triggers SET agent_key='reader' WHERE agent_key='observer'`); err != nil {
		log.Printf("[reader-unify] 迁移 observer 触发器失败: %v", err)
		return
	}
	// ③ 合并成唯一一条双条件 trigger（补齐消息/开关），删掉其余行。
	all, err := pg.ListTriggersFor("reader")
	if err != nil {
		log.Printf("[reader-unify] 复读 reader 触发器失败: %v", err)
		return
	}
	if len(all) == 0 {
		if _, err := pg.CreateTrigger(unifiedReaderTrigger()); err != nil {
			log.Printf("[reader-unify] 新建双条件触发器失败: %v", err)
		}
		return
	}
	keep := all[0]
	keep.Enabled = true
	keep.OnProjectGraph = true
	keep.IntervalSec = 1800
	// 前缀是双条件 trigger 判别作用域的功能必需：存量行的旧 message 不带前缀，
	// 这里保留用户可能写过的正文、只补前缀（不覆盖用户手改）；全新库已带前缀
	// 则原样保留，收敛本身幂等。
	if !strings.HasPrefix(strings.TrimSpace(keep.ProjectGraphMessage), "【scope=project】") {
		keep.ProjectGraphMessage = unifiedGraphMessage + " " + strings.TrimSpace(keep.ProjectGraphMessage)
	}
	if !strings.HasPrefix(strings.TrimSpace(keep.IntervalMessage), "【scope=cross】") {
		keep.IntervalMessage = unifiedIntervalMessage + " " + strings.TrimSpace(keep.IntervalMessage)
	}
	if err := pg.UpdateTrigger(keep); err != nil {
		log.Printf("[reader-unify] 更新双条件触发器失败: %v", err)
	}
	for _, t := range all[1:] {
		if err := pg.DeleteTrigger(t.ID); err != nil {
			log.Printf("[reader-unify] 删除多余触发器 %d 失败: %v", t.ID, err)
		}
	}
	log.Printf("[reader-unify] 已收敛为 reader 单 agent / 单条双条件触发器")
}

// taskIntelLinkToolsV9Flag 是「勾连工具归属迁到 reader 且描述/参数已刷新」的
// 一次性标记。绑定本身每次启动都覆盖（幂等），此 flag 只控制 schema/描述刷新。
const taskIntelLinkToolsV9Flag = "task_intel_link_tools_v9"

// taskIntelLinkToolsV16Flag 是「勾连工具描述已按 reader_visible 口径刷新」的
// 一次性标记。V9 的刷新只做一次，存量库不会再刷；V16 把描述里的闸门从
// reader_enabled 改成 reader_visible（入向开关），要让页面上看到的参数说明
// 与实际行为一致，必须再刷一次。
const taskIntelLinkToolsV16Flag = "task_intel_link_tools_v16_vis"

// seedProjectTools 把项目工具 SeedTool 入库（首插生效），并跑阅读者的
// seed/收敛/升级。由 seedOrchestrationTools 末尾调用——agent 绑定要求工具行
// 先存在（reporter 同款顺序依赖）。绑定不给 auto/planner：跨任务读图+写 hint
// 是阅读者特权，最小暴露面。tool_base='none' 两 key 都保留（只读安全红线）。
func (s *Server) seedProjectTools() {
	// V12-CLEANUP：旧洞察工具已从代码删除，存量库里还留着行。不清掉的话工具页
	// 会显示一个点不动的条目、agent 绑定列表里也挂着不存在的名字。
	for _, key := range []string{
		"write_project_insight", "write_global_insight",
		"read_all_project_insights", "reject_insight",
	} {
		if _, err := s.m.pg.Exec(`DELETE FROM tools WHERE key=$1 AND system`, key); err != nil {
			log.Printf("[project-tools] 清理废弃工具 %s: %v", key, err)
		}
	}
	// 观察者/阅读者四件工具：seed 后【无条件】把绑定覆盖成 reader。
	// 原来是 SeedTool-only（首插生效）+ seedReaderAgent 里 AddAgentToToolBinding
	// 兜一次；新增 read_cross_project_assets 时，存量库因为 seedReaderAgent 有
	// flag 早退，新工具就停在 agents=[] 上——线上表现是「工具在、阅读者调不到」。
	emptyBindings, _ := json.Marshal([]string{})
	readerAgents, _ := json.Marshal([]string{"reader"})
	for _, t := range append(s.projectObserverTools(), s.projectReaderTools()...) {
		schema, _ := json.Marshal(t.InputSchema())
		if err := s.m.PG().SeedTool(t.Name(), t.Description(), schema, emptyBindings); err != nil {
			log.Printf("[project-tools] seed %s: %v", t.Name(), err)
			continue
		}
		if err := s.m.PG().SetSystemToolAgents(t.Name(), readerAgents); err != nil {
			log.Printf("[project-tools] bind %s → reader: %v", t.Name(), err)
		}
	}
	// V9-READER：情报表勾连工具全部只绑 reader（read_task_intel / link_tasks /
	// request_reader_links / adopt_related_task / dismiss_related_task）。
	// 与 reject_insight 的「首插生效」不同——归属迁移必须能改掉存量库的旧绑定
	// （V7 曾把前三件绑 planner），所以这里 seed 后无条件覆盖 agents；描述/参数
	// 结构用一次性 flag 刷新到代码默认，避免每次重启冲掉页面上的参数说明编辑。
	agents, err := json.Marshal([]string{"reader"})
	if err != nil {
		log.Printf("[project-tools] seed reader link agents: %v", err)
	} else {
		refresh := false
		if v, _, _ := s.m.pg.GetSetting(taskIntelLinkToolsV9Flag); v != "true" {
			refresh = true
		}
		if v, _, _ := s.m.pg.GetSetting(taskIntelLinkToolsV16Flag); v != "true" {
			refresh = true
		}
		for _, t := range s.taskIntelReaderTools() {
			schema, serr := json.Marshal(t.InputSchema())
			if serr != nil {
				log.Printf("[project-tools] seed %s schema: %v", t.Name(), serr)
				continue
			}
			if err := s.m.PG().SeedTool(t.Name(), t.Description(), schema, agents); err != nil {
				log.Printf("[project-tools] seed %s: %v", t.Name(), err)
			}
			if refresh {
				if err := s.m.PG().RefreshToolDefaults(t.Name(), t.Description(), schema); err != nil {
					log.Printf("[project-tools] refresh %s: %v", t.Name(), err)
				}
			}
			if err := s.m.PG().SetSystemToolAgents(t.Name(), agents); err != nil {
				log.Printf("[project-tools] bind %s → reader: %v", t.Name(), err)
			}
		}
		if refresh {
			if err := s.m.pg.SetSetting(taskIntelLinkToolsV9Flag, "true"); err != nil {
				log.Printf("[project-tools] 写入 %s 标记失败: %v", taskIntelLinkToolsV9Flag, err)
			}
			if err := s.m.pg.SetSetting(taskIntelLinkToolsV16Flag, "true"); err != nil {
				log.Printf("[project-tools] 写入 %s 标记失败: %v", taskIntelLinkToolsV16Flag, err)
			}
		}
	}
	// V6-U3 顺序：先建 reader（全新库）→ 再收敛存量库双链（置 reader_unified_v1）
	// → observer 见 flag 早退 → 最后升级 prompt。
	s.seedReaderAgent()
	s.unifyReaderAgent()
	s.seedObserverAgent()
	s.reconcileReaderAgentNames()

	// V6-U3：reader prompt 默认正文升级到新版。seedReaderAgent 有
	// 一次性 flag 早退，SeedPromptIfEmpty 又是「已有任一版本就 no-op」，所以
	// 存量库里已建好的 reader 永远拿不到新正文——必须每次启动无条件收编
	// （动作本身幂等：逐字节比对旧默认才升级，见 upgradeReaderPrompt）。
	s.upgradeReaderPrompt()
	// V14-ANCHOR：再把未编辑的默认正文升到「锚点触发 + 预置候选」口径。
	// 顺序在 V13 之后：V13 可能刚把正文从更旧的版本升上来，这里接着升到最新。
	s.upgradeReaderPromptV14()
	s.upgradeReaderPromptV15()
	s.upgradeReaderPromptV16()
	s.upgradeReaderPromptV17()
	s.upgradeReaderPromptV18()
	s.reconcileReaderTriggerV15()
	s.backfillReaderVisibleV16()
	s.adoptOrphanTasksV17()

	// V4 安全面：只读总结型 agent 剥离执行底座（tool_base='none'，装配层不再注入
	// DefaultTools，见 agent/chat.go chatBaseTools——reader 触发会话实测 21 次
	// Bash 直连 psql 越权侦查，conv#60 DB 明文密码进活动流）。
	// 刻意放在两 seed 之外、每次启动幂等执行：seed 函数有一次性 flag 早退，存量库
	// 里已建的 observer/reader 行若只写在 seed 内永远收编不到。其余 agent 不写此
	// 列，保持 schema 默认 'default'（worker/planner/mainagent/reporter 底座不变）。
	for _, key := range []string{"observer", "reader"} {
		if err := s.m.pg.SetAgentToolBase(key, "none"); err != nil {
			log.Printf("[project-tools] 设置 %s tool_base 失败: %v", key, err)
		}
	}
}

// reconcileReaderAgentNames 一次性把历史默认显示名改成 V8-NAME 称谓：observer
// →「跨任务阅读者」、reader →「跨项目阅读者」。只改「名字仍等于旧默认」且
// 「描述仍等于旧默认」的字段——用户在 Agent 页自定义过的名字/描述一律不动。
// 内部 key 与绑定关系不变，改的只是展示层。
func (s *Server) reconcileReaderAgentNames() {
	pg := s.m.pg
	if pg == nil {
		return
	}
	const flag = "reader_agent_names_v9"
	if v, _, _ := pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = pg.SetSetting(flag, "true") }()

	const readerDesc = "跨项目阅读者：项目内视角称「跨任务阅读者」（图变更触发），跨项目视角称「跨项目阅读者」（定时触发），共用一个 agent、一条双条件触发器。读全项目投影/单任务图、写项目洞察、必要时提醒任务；定时读跨项目资产信号、写跨项目洞察。"
	const observerDesc = "跨任务阅读者（项目内）：项目探索图变更时自动触发，读全项目投影，把可借鉴处写成项目洞察、必要时提醒相关任务。默认惰性（项目未开跨任务阅读者开关时不触发）。"
	for _, r := range []struct {
		key, oldName, newName, oldDesc, newDesc string
	}{
		{"observer", "跨任务观察者", "跨任务阅读者",
			"项目级跨任务观察：项目探索图变更时自动触发，读全项目投影，把可借鉴处写成项目洞察、必要时提醒相关任务。默认惰性（项目未开观察者开关时不触发）。", observerDesc},
		{"reader", "统一阅读者", "阅读者",
			"统一阅读者：项目内观察(图变更触发)与跨项目串联(定时触发)共用一个 agent、一条双条件触发器。读全项目投影/单任务图、写项目洞察、必要时提醒任务；定时读跨项目资产信号、写跨项目洞察。", readerDesc},
		{"reader", "跨项目阅读者", "阅读者", readerDesc, readerDesc},
	} {
		a, err := pg.GetAgentByKey(r.key)
		if err != nil || a == nil || a.Name != r.oldName {
			continue // 不存在或用户改过名字 → 不动
		}
		desc := a.Description
		if desc == r.oldDesc {
			desc = r.newDesc
		}
		if err := pg.UpdateAgentMeta(r.key, r.newName, desc); err != nil {
			log.Printf("[project-tools] 重命名 %s 失败: %v", r.key, err)
		}
	}
}

// readerPromptUpgradeFlag 是「默认正文已切换到 V10-READER 读图判定版」的一次性
// 标记。V8-NAME 的旧 flag（reader_prompt_names_v8）在存量库已置位，继续用它
// 会让新流程永远到不了 reader；换 flag 即再执行一次「逐字节比对旧默认才升级」
// 的幂等收编。
const readerPromptUpgradeFlagV13 = "reader_prompt_no_insight_v13"

// readerPromptUpgrade 是 upgradeReaderPrompt 的纯判定结果（无库可单测）。
type readerPromptUpgrade int

const (
	// readerPromptKeep：当前正文已被用户编辑——不覆盖。
	readerPromptKeep readerPromptUpgrade = iota
	// readerPromptSeed：当前为空（seed 曾失败）——直接播种新默认。
	readerPromptSeed
	// readerPromptReplace：当前与旧默认逐字节相同（用户没编辑过）——追加新版本。
	readerPromptReplace
)

// readerPromptUpgradeFor 是「能不能升级」的纯判定：旧默认有五个——readerPromptV1
// （V4-E 之前）、readerPrompt（V4-E 资产优先版）、readerUnifiedPromptV6（V6 统一
// 版）、readerUnifiedPrompt（V7-LINK 勾连版）与 readerUnifiedPromptNames
// （V8-NAME 称谓版）。当前与任一逐字节相同＝用户没编辑过，升到 V9-READER 的
// 下钻判定版；已是当前版本或用户手改的正文一律 Keep，不覆盖。
func readerPromptUpgradeFor(cur string) readerPromptUpgrade {
	switch strings.TrimSpace(cur) {
	case "":
		return readerPromptSeed
	case readerPromptV1, readerPrompt, readerUnifiedPromptV6, readerUnifiedPrompt, readerUnifiedPromptNames, readerUnifiedPromptV9, readerUnifiedPromptV10, readerUnifiedPromptV11, readerUnifiedPromptV12, readerUnifiedPromptV13:
		return readerPromptReplace
	default:
		return readerPromptKeep
	}
}

// readerPromptUpgradeFlagV14 是 V14-ANCHOR 的一次性升级标记。
// 为什么要新标记：V13 的 flag 在存量库里已经是 true，同一个开关不会再跑一遍。
const readerPromptUpgradeFlagV14 = "reader_prompt_anchor_v14"

// reconcileReaderTriggerV15 把存量库 reader 触发器上的「每 30 分钟定时」条件
// 摘掉：跨项目已并进锚点流程（V15-SCOPE）。只动 reader 这一条、只做一次。
func (s *Server) reconcileReaderTriggerV15() {
	pg := s.m.pg
	if pg == nil {
		return
	}
	const flag = "reader_trigger_no_interval_v15"
	if v, _, _ := pg.GetSetting(flag); v == "true" {
		return
	}
	trs, err := pg.ListTriggersFor("reader")
	if err != nil {
		return
	}
	for _, tr := range trs {
		if tr.IntervalSec == 0 {
			continue
		}
		tr.IntervalSec = 0
		if err := pg.UpdateTrigger(tr); err != nil {
			log.Printf("[reader] 关闭定时条件失败: %v", err)
			return
		}
		log.Printf("[reader] 已摘掉定时条件（V15 起跨项目并进锚点流程）")
	}
	_ = pg.SetSetting(flag, "true")
}

// readerVisibleBackfillFlag 是 V16-VIS 一次性回填的标记。
const readerVisibleBackfillFlag = "reader_visible_backfill_v16"

// backfillReaderVisibleV16 把老库里「项目 reader_enabled=true」的历史语义
// 翻译成新的入向开关：升级前 reader_enabled 同时表示「我要读别人」和
// 「别人能读我」，升级后两者拆开且 reader_visible 默认 false——不回填的话，
// 已经在做跨项目串联的库会在升级瞬间静默失去可见性，等下次有人问
// 「为什么跨项目没候选」才发现。
//
// 只回填一次（flag 管住），并且以项目为准：项目 reader_enabled=true → 项目与
// 其下所有任务 reader_visible=true。全新库没有存量行，这一步是空转。
// adoptOrphanTasksV17 把没有项目归属的历史任务收养到「未分类」项目（V17）。
//
// 用户口径：项目只是任务的集合和下发层，任务必须挂在项目上——「未分组」不是
// 一种状态，就是一个普通项目。落地方式：启动时把 project_id IS NULL 的行写进
// 未分类项目，项目视图里它就是一行普通项目，增删改查同一套动作，不再需要任何
// 特殊分支。Run 一次即可，新建任务的入口本来就会落 EnsureUncategorizedProject。
func (s *Server) adoptOrphanTasksV17() {
	pg := s.m.pg
	if pg == nil {
		return
	}
	p, err := pg.EnsureUncategorizedProject()
	if err != nil || p == nil {
		log.Printf("[projects] 未分类项目不可用，跳过孤儿任务收养: %v", err)
		return
	}
	n, err := pg.AdoptOrphanTasks(p.ID)
	if err != nil {
		log.Printf("[projects] 收养未分组任务失败: %v", err)
		return
	}
	if n > 0 {
		log.Printf("[projects] 已把 %d 个无项目任务归入「%s」(%d)", n, p.Name, p.ID)
	}
}

func (s *Server) backfillReaderVisibleV16() {
	pg := s.m.pg
	if pg == nil {
		return
	}
	if v, _, _ := pg.GetSetting(readerVisibleBackfillFlag); v == "true" {
		return
	}
	if _, err := pg.Exec(`UPDATE projects SET reader_visible = reader_enabled WHERE reader_visible IS DISTINCT FROM reader_enabled`); err != nil {
		log.Printf("[reader] 回填 projects.reader_visible 失败: %v", err)
		return
	}
	if _, err := pg.Exec(`UPDATE tasks t SET reader_visible = p.reader_enabled
FROM projects p WHERE p.id = t.project_id AND t.reader_visible IS DISTINCT FROM p.reader_enabled`); err != nil {
		log.Printf("[reader] 回填 tasks.reader_visible 失败: %v", err)
		return
	}
	_ = pg.SetSetting(readerVisibleBackfillFlag, "true")
	log.Printf("[reader] 已按历史 reader_enabled 回填阅读者可视性（V16 一次性）")
}

// readerPromptUpgradeFlagV15 是 V15-SCOPE 的一次性升级标记。
const readerPromptUpgradeFlagV15 = "reader_prompt_scope_v15"

// upgradeReaderPromptV15 把未编辑过的默认正文升到 V15-SCOPE。
// 只改默认值：用户手改过的正文一律保留（新流程仍生效，只是正文口径旧）。
func (s *Server) upgradeReaderPromptV15() {
	pg := s.m.pg
	if pg == nil {
		return
	}
	if v, _, _ := pg.GetSetting(readerPromptUpgradeFlagV15); v == "true" {
		return
	}
	a, err := pg.GetAgentByKey("reader")
	if err != nil || a == nil {
		return
	}
	cur, err := pg.CurrentPrompt(a.ID)
	if err != nil {
		log.Printf("[reader] 读取当前 prompt 失败: %v", err)
		return
	}
	trimmed := strings.TrimSpace(cur)
	replaceable := trimmed == "" || trimmed == readerUnifiedPromptV14 ||
		trimmed == readerUnifiedPromptV13 || trimmed == readerUnifiedPromptV12 ||
		trimmed == readerUnifiedPromptV11 || trimmed == readerUnifiedPromptV10
	if replaceable {
		if _, err := pg.SavePrompt(a.ID, readerUnifiedPromptV15,
			"V15-SCOPE 默认正文：同项目/跨项目同一流程，门槛 60/75，判官读完整图，hint 带可试路径", "system"); err != nil {
			log.Printf("[reader] 升级 V15 默认 prompt 失败: %v", err)
			return
		}
		log.Printf("[reader] 已把默认 prompt 升级为 V15-SCOPE")
	} else {
		log.Printf("[reader] 当前 prompt 已被用户编辑，跳过 V15 默认正文升级")
	}
	if err := pg.SetSetting(readerPromptUpgradeFlagV15, "true"); err != nil {
		log.Printf("[reader] 写入 V15 升级标记失败: %v", err)
	}
}

// readerPromptUpgradeFlagV16 是 V16 的一次性升级标记（门槛 75/85 + 候选强制出结论）。
const readerPromptUpgradeFlagV16 = "reader_prompt_scope_v16"

// upgradeReaderPromptV16 把未编辑过的默认正文升到 V16。
// 只改默认值：用户手改过的正文一律保留。
func (s *Server) upgradeReaderPromptV16() {
	pg := s.m.pg
	if pg == nil {
		return
	}
	if v, _, _ := pg.GetSetting(readerPromptUpgradeFlagV16); v == "true" {
		return
	}
	a, err := pg.GetAgentByKey("reader")
	if err != nil || a == nil {
		return
	}
	cur, err := pg.CurrentPrompt(a.ID)
	if err != nil {
		log.Printf("[reader] 读取当前 prompt 失败: %v", err)
		return
	}
	trimmed := strings.TrimSpace(cur)
	replaceable := trimmed == "" || trimmed == readerUnifiedPromptV15 ||
		trimmed == readerUnifiedPromptV14 || trimmed == readerUnifiedPromptV13 ||
		trimmed == readerUnifiedPromptV12 || trimmed == readerUnifiedPromptV11 ||
		trimmed == readerUnifiedPromptV10
	if replaceable {
		if _, err := pg.SavePrompt(a.ID, readerUnifiedPromptV16,
			"V16：采纳门槛 75/85，候选必须出结论不得留 candidate", "system"); err != nil {
			log.Printf("[reader] 升级 V16 默认 prompt 失败: %v", err)
			return
		}
		log.Printf("[reader] 已把默认 prompt 升级为 V16（门槛 75/85）")
	} else {
		log.Printf("[reader] 当前 prompt 已被用户编辑，跳过 V16 默认正文升级")
	}
	if err := pg.SetSetting(readerPromptUpgradeFlagV16, "true"); err != nil {
		log.Printf("[reader] 写入 V16 升级标记失败: %v", err)
	}
}

// readerPromptUpgradeFlagV17 是 V17 的一次性升级标记：每对任务只判一次 +
// 裁判改有界证据视图。
const readerPromptUpgradeFlagV17 = "reader_prompt_scope_v17"

// upgradeReaderPromptV17 把未编辑过的默认正文升到 V17。
// 只改默认值：用户手改过的正文一律保留。
func (s *Server) upgradeReaderPromptV17() {
	pg := s.m.pg
	if pg == nil {
		return
	}
	if v, _, _ := pg.GetSetting(readerPromptUpgradeFlagV17); v == "true" {
		return
	}
	a, err := pg.GetAgentByKey("reader")
	if err != nil || a == nil {
		return
	}
	cur, err := pg.CurrentPrompt(a.ID)
	if err != nil {
		log.Printf("[reader] 读取当前 prompt 失败: %v", err)
		return
	}
	trimmed := strings.TrimSpace(cur)
	replaceable := trimmed == "" || trimmed == readerUnifiedPromptV16 ||
		trimmed == readerUnifiedPromptV15 || trimmed == readerUnifiedPromptV14 ||
		trimmed == readerUnifiedPromptV13 || trimmed == readerUnifiedPromptV12 ||
		trimmed == readerUnifiedPromptV11 || trimmed == readerUnifiedPromptV10
	if replaceable {
		if _, err := pg.SavePrompt(a.ID, readerUnifiedPromptV17,
			"V17：每对任务只进一次候选，裁判改有界证据视图（不再读整图）", "system"); err != nil {
			log.Printf("[reader] 升级 V17 默认 prompt 失败: %v", err)
			return
		}
		log.Printf("[reader] 已把默认 prompt 升级为 V17（配对只判一次 + 裁判有界证据视图）")
	} else {
		log.Printf("[reader] 当前 prompt 已被用户编辑，跳过 V17 默认正文升级")
	}
	if err := pg.SetSetting(readerPromptUpgradeFlagV17, "true"); err != nil {
		log.Printf("[reader] 写入 V17 升级标记失败: %v", err)
	}
}

// readerPromptUpgradeFlagV18 是 2027-01-02 知识复用重构版升级标记。
const readerPromptUpgradeFlagV18 = "reader_prompt_index_plays_v18"

// upgradeReaderPromptV18 把未编辑过的默认正文升到 V18（新机械索引/重评/
// 有界视图补证/逐接口逐打法可消费 hint）。用户手改过的正文一律保留。
func (s *Server) upgradeReaderPromptV18() {
	pg := s.m.pg
	if pg == nil {
		return
	}
	if v, _, _ := pg.GetSetting(readerPromptUpgradeFlagV18); v == "true" {
		return
	}
	a, err := pg.GetAgentByKey("reader")
	if err != nil || a == nil {
		return
	}
	cur, err := pg.CurrentPrompt(a.ID)
	if err != nil {
		log.Printf("[reader] 读取当前 prompt 失败: %v", err)
		return
	}
	trimmed := strings.TrimSpace(cur)
	replaceable := trimmed == "" || trimmed == readerUnifiedPromptV17 || trimmed == readerUnifiedPromptV16 ||
		trimmed == readerUnifiedPromptV15 || trimmed == readerUnifiedPromptV14 || trimmed == readerUnifiedPromptV13 ||
		trimmed == readerUnifiedPromptV12 || trimmed == readerUnifiedPromptV11 || trimmed == readerUnifiedPromptV10 ||
		trimmed == readerUnifiedPromptV9
	if replaceable {
		if _, err := pg.SavePrompt(a.ID, readerUnifiedPromptV18,
			"V18：轻量特征索引机械比对 + 证据签名重评 + 有界视图/补证 + 逐接口逐打法可消费 hint", "system"); err != nil {
			log.Printf("[reader] 升级 V18 默认 prompt 失败: %v", err)
			return
		}
		log.Printf("[reader] 已把默认 prompt 升级为 V18（特征索引 + 逐接口逐打法 hint）")
	} else {
		log.Printf("[reader] 当前 prompt 已被用户编辑，跳过 V18 默认正文升级")
	}
	if err := pg.SetSetting(readerPromptUpgradeFlagV18, "true"); err != nil {
		log.Printf("[reader] 写入 V18 升级标记失败: %v", err)
	}
}

// upgradeReaderPromptV14 把未编辑过的默认正文升到 V14-ANCHOR。
//
// 只做一件事：scope=project 的入口从「自己找候选」改成「读触发消息里服务端
// 算好的候选」。为什么必须换：V14 起图变更触发是按【锚点任务】单发的，消息
// 里不再有「本批变更清单」让模型挑发起方；继续用旧正文会让它去 request_reader_links
// 现查，等于多花一轮工具调用还可能查到另一批候选。
func (s *Server) upgradeReaderPromptV14() {
	pg := s.m.pg
	if pg == nil {
		return
	}
	if v, _, _ := pg.GetSetting(readerPromptUpgradeFlagV14); v == "true" {
		return
	}
	a, err := pg.GetAgentByKey("reader")
	if err != nil || a == nil {
		return
	}
	cur, err := pg.CurrentPrompt(a.ID)
	if err != nil {
		log.Printf("[reader] 读取当前 prompt 失败: %v", err)
		return
	}
	trimmed := strings.TrimSpace(cur)
	replaceable := trimmed == "" || trimmed == readerUnifiedPromptV13 ||
		trimmed == readerUnifiedPromptV12 || trimmed == readerUnifiedPromptV11 ||
		trimmed == readerUnifiedPromptV10 || trimmed == readerUnifiedPromptV9
	if replaceable {
		if _, err := pg.SavePrompt(a.ID, readerUnifiedPromptV14,
			"V14-ANCHOR 默认正文升级：图变更改为按锚点任务触发，候选由服务端 SQL 比对后直接给出", "system"); err != nil {
			log.Printf("[reader] 升级 V14 默认 prompt 失败: %v", err)
			return
		}
		log.Printf("[reader] 已把默认 prompt 升级为 V14-ANCHOR（锚点触发 + 预置候选）")
	} else {
		log.Printf("[reader] 当前 prompt 已被用户编辑，跳过 V14 默认正文升级（新流程仍生效，只差正文口径）")
	}
	if err := pg.SetSetting(readerPromptUpgradeFlagV14, "true"); err != nil {
		log.Printf("[reader] 写入 V14 升级标记失败: %v", err)
	}
}

// upgradeReaderPrompt 把存量库 reader 的 system prompt 升到 V9-READER 下钻判定版：
//
//   - 当前 prompt 为空（seed 曾失败）→ 播种新默认；
//   - 当前 prompt 与任一旧默认（readerPromptV1 / readerPrompt /
//     readerUnifiedPromptV6 / readerUnifiedPrompt / readerUnifiedPromptNames）
//     逐字节相同＝用户没编辑过 → 追加一个新版本（SavePrompt 保留历史，可在 UI 回滚）；
//   - 已是当前版本或已被用户编辑 → 不覆盖，只记一行日志并置 flag。
//
// 用「逐字节比对旧默认」而不是无条件 ResetPromptToDefault：后者会把用户手写
// 的正文冲掉。这也是不能照搬 SetAgentToolBase「无脑写」的原因——tool_base 是
// 单选列，prompt 是版本历史，无条件写会每重启多一版垃圾版本。
func (s *Server) upgradeReaderPrompt() {
	pg := s.m.pg
	if pg == nil {
		return
	}
	if v, _, _ := pg.GetSetting(readerPromptUpgradeFlagV13); v == "true" {
		return
	}
	a, err := pg.GetAgentByKey("reader")
	if err != nil || a == nil {
		return // agent 还没建（被用户删掉/seed 未跑）→ 不置 flag，下次再试
	}
	cur, err := pg.CurrentPrompt(a.ID)
	if err != nil {
		log.Printf("[reader] 读取当前 prompt 失败: %v", err)
		return
	}
	switch readerPromptUpgradeFor(cur) {
	case readerPromptSeed:
		if err := pg.SeedPromptIfEmpty(a.ID, readerUnifiedPromptV13); err != nil {
			log.Printf("[reader] 播种新默认 prompt 失败: %v", err)
			return
		}
		log.Printf("[reader] 已播种 V12-CLEANUP 默认 prompt")
	case readerPromptReplace:
		if _, err := pg.SavePrompt(a.ID, readerUnifiedPromptV13, "V12-CLEANUP 默认正文升级：删除洞察工具，跨项目串联改走 adopt/push_task_hint", "system"); err != nil {
			log.Printf("[reader] 升级默认 prompt 失败: %v", err)
			return
		}
		log.Printf("[reader] 已把未编辑的默认 prompt 升级为 V12-CLEANUP 无洞察版（历史版本保留）")
	default:
		log.Printf("[reader] 当前 prompt 已是新版或被用户编辑，跳过默认正文升级（如需新流程请手动恢复内置默认）")
	}
	if err := pg.SetSetting(readerPromptUpgradeFlagV13, "true"); err != nil {
		log.Printf("[reader] 写入 prompt 升级标记失败: %v", err)
	}
}

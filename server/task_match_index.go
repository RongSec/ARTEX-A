package server

// 轻量特征索引：替代「每轮锚点都做全库 SQL 精确 JOIN + 模糊匹配」的机械比对层。
//
// 数据来源：
//   - task_interfaces（Worker/Planner 登记 + 抽取器兜底的按主机接口表）；
//   - task_intel 的凭据/组件/资产行（非接口类信号）；
//   - 兼容旧任务：某任务在 task_interfaces 里没有任何行时，用 task_intel 的
//     endpoint 行（hosts 拆成多个主机）临时构造成接口行进入索引，不要求回填。
//
// 特征分强弱（2027-01-02 下调单项分值，避免单条接口命中就轻易进候选）：
//   同主机同接口 18、同接口异主机 10、同主机 4、凭据 10；
//   同路径异方法 4、参数重叠每项 1（封顶 2）、同路径族 2、同组件 2；
// 各档有累计上限，最终 0-100；同项目门槛 24 / 跨项目门槛 36；强档≥36、中档≥24；
// 单条同主机同接口 18 分不再直接达到同项目门槛，需要至少两条呼应证据。
// 手动探针门槛 12（一条接口即可回候选，交给裁判读图）。低分候选不落任何「永久
// 屏蔽」标记，后续内容补全/新增可重新算分。

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

const (
	readerIndexTTL              = 15 * time.Second
	readerMatchExactScore       = 18.0
	readerMatchSameShapeScore   = 10.0
	readerMatchSamePathScore    = 4.0
	readerMatchSimilarScore     = 2.0
	readerMatchSameHostScore    = 4.0
	readerMatchCredentialScore  = 10.0
	readerMatchComponentScore   = 2.0
	readerMatchParamBonusPer    = 1.0
	readerMatchParamBonusCap    = 2.0
	readerMatchExactCap         = 54.0
	readerMatchSameShapeCap     = 30.0
	readerMatchSamePathCap      = 12.0
	readerMatchSimilarCap       = 8.0
	readerMatchCredentialCap    = 20.0
	readerMatchComponentCap     = 6.0
	readerMatchStrongThreshold  = 36.0
	readerMatchMediumThreshold  = readerLinkMinScoreSameProject
)

type indexTaskMeta struct {
	TaskID        int64
	ProjectID     int64
	Name          string
	Status        string
	Queued        bool
	Paused        bool
	ReaderVisible bool
	Findings      int
	Intents       int
	Terminal      bool
}

type indexPosting struct {
	TaskID    int64
	ProjectID int64
	Kind      string // endpoint / credential / component / asset
	Host      string
	Method    string
	Path      string
	Purpose   string
	Value     string
	Params    []string
	Feature   string
	RefKey    string
}

type taskMatchIndex struct {
	BuiltAt   time.Time
	BuildMs   int64
	Tasks     map[int64]*indexTaskMeta
	ByFeature map[string][]indexPosting
	// ByTask 保存每个任务进入索引的接口（锚点查询时不需要再回库）。
	ByTask map[int64][]db.TaskInterface
	// TaskNonEndpoints 是凭据/组件/资产命中的任务映射（引用 task_intel 的键）。
	CredByTask map[int64][]string
	CompByTask map[int64][]string
	Rows       int
}

func endpointFamily(path string) string {
	segs := strings.Split(strings.Trim(path, "/"), "/")
	if len(segs) < 3 {
		return ""
	}
	return "/" + strings.ToLower(segs[0]) + "/" + strings.ToLower(segs[1])
}

func endpointShapeFeature(method, path string) string {
	return "mp|" + strings.ToLower(strings.TrimSpace(method)) + "|" + strings.ToLower(strings.TrimSpace(path))
}

func endpointExactFeature(host, method, path string) string {
	return "hmp|" + strings.ToLower(strings.TrimSpace(host)) + "|" + strings.ToLower(strings.TrimSpace(method)) + "|" + strings.ToLower(strings.TrimSpace(path))
}

func endpointPathFeature(path string) string {
	return "p|" + strings.ToLower(strings.TrimSpace(path))
}

func endpointFamilyFeature(fam string) string {
	return "fam|" + fam
}

func endpointHostFeature(host string) string {
	if strings.TrimSpace(host) == "" {
		return ""
	}
	return "host|" + strings.ToLower(strings.TrimSpace(host))
}

// readerEvidenceSignature 由候选命中明细算稳定签名：只看「哪类证据、命中什么、
// 哪台主机、命中档位」。用途文案、URL 展示值、参数加分等后续可被异步补全或
// 微调的字段不进入签名，避免同一批证据被反复重判；只有新增/替换/删除命中键
// 或命中档位变化（真正的证据变化）才会变化。
func readerEvidenceSignature(hits []readerLinkHit) string {
	type sigHit struct {
		Kind  string `json:"k"`
		Key   string `json:"y"`
		Host  string `json:"h,omitempty"`
		Match string `json:"m,omitempty"`
	}
	arr := make([]sigHit, 0, len(hits))
	for _, h := range hits {
		arr = append(arr, sigHit{Kind: strings.ToLower(strings.TrimSpace(h.Kind)), Key: strings.ToLower(strings.TrimSpace(h.Key)),
			Host: strings.ToLower(strings.TrimSpace(h.Host)), Match: strings.ToLower(strings.TrimSpace(h.Match))})
	}
	sort.Slice(arr, func(i, j int) bool {
		a, _ := json.Marshal(arr[i])
		b, _ := json.Marshal(arr[j])
		return string(a) < string(b)
	})
	raw, _ := json.Marshal(arr)
	sum := sha1.Sum(raw)
	return hex.EncodeToString(sum[:10])
}

func (s *Server) invalidateTaskMatchIndex() {
	s.matchIndexMu.Lock()
	s.matchIndex = nil
	s.matchIndexMu.Unlock()
}

func (s *Server) getTaskMatchIndex(ctx context.Context, force bool) (*taskMatchIndex, error) {
	s.matchIndexMu.RLock()
	idx := s.matchIndex
	s.matchIndexMu.RUnlock()
	if !force && idx != nil && time.Since(idx.BuiltAt) < readerIndexTTL {
		return idx, nil
	}
	built, err := s.buildTaskMatchIndex(ctx)
	if err != nil {
		return nil, err
	}
	s.matchIndexMu.Lock()
	s.matchIndex = built
	s.matchIndexMu.Unlock()
	return built, nil
}

func (s *Server) buildTaskMatchIndex(ctx context.Context) (*taskMatchIndex, error) {
	start := time.Now()
	idx := &taskMatchIndex{
		BuiltAt:    start,
		Tasks:      map[int64]*indexTaskMeta{},
		ByFeature:  map[string][]indexPosting{},
		ByTask:     map[int64][]db.TaskInterface{},
		CredByTask: map[int64][]string{},
		CompByTask: map[int64][]string{},
	}
	rows, err := s.m.pg.QueryContext(ctx, `
SELECT t.id, COALESCE(t.project_id,0), COALESCE(NULLIF(t.name,''), t.description), t.status,
       t.queued, t.paused, t.reader_visible,
       (SELECT COUNT(*) FROM findings f WHERE f.task_id = t.id),
       (SELECT COUNT(*) FROM exploration_nodes en WHERE en.exploration_id = t.exploration_id AND en.kind='intent')
FROM tasks t WHERE t.deleted_at IS NULL`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		m := &indexTaskMeta{}
		if err := rows.Scan(&m.TaskID, &m.ProjectID, &m.Name, &m.Status, &m.Queued, &m.Paused, &m.ReaderVisible, &m.Findings, &m.Intents); err != nil {
			rows.Close()
			return nil, err
		}
		m.Terminal = m.Status == "done" || m.Status == "timeout" || m.Status == "failed"
		idx.Tasks[m.TaskID] = m
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	ifaces, err := s.m.pg.AllTaskInterfaces(ctx)
	if err != nil {
		return nil, err
	}
	hasIface := map[int64]bool{}
	for _, it := range ifaces {
		if _, ok := idx.Tasks[it.TaskID]; !ok {
			continue
		}
		hasIface[it.TaskID] = true
		idx.ByTask[it.TaskID] = append(idx.ByTask[it.TaskID], it)
		idx.addEndpointPosting(it)
		idx.Rows++
	}
	// 兼容旧数据：没有任何 task_interfaces 行的任务，用旧 task_intel endpoint 行
	// 在内存里拆成按主机接口（不写库、不要求迁移）。
	legacyRows, err := s.m.pg.QueryContext(ctx, `SELECT task_id, key, value, detail FROM task_intel WHERE kind='endpoint'`)
	if err == nil {
		for legacyRows.Next() {
			var taskID int64
			var key, value string
			var detailRaw []byte
			if legacyRows.Scan(&taskID, &key, &value, &detailRaw) != nil {
				continue
			}
			if hasIface[taskID] {
				continue
			}
			if _, ok := idx.Tasks[taskID]; !ok {
				continue
			}
			var d struct {
				Hosts   []string `json:"hosts"`
				Purpose string   `json:"purpose"`
				Params  []string `json:"params"`
			}
			_ = json.Unmarshal(detailRaw, &d)
			method, path := splitEndpointKey(key)
			if path == "" || path == "/" {
				continue
			}
			hosts := d.Hosts
			if len(hosts) == 0 {
				hosts = []string{""}
			}
			for _, h := range hosts {
				it := db.TaskInterface{TaskID: taskID, Host: strings.ToLower(strings.TrimSpace(h)), Method: method,
					Path: path, Purpose: d.Purpose, Params: d.Params, URL: value}
				idx.ByTask[taskID] = append(idx.ByTask[taskID], it)
				idx.addEndpointPosting(it)
				idx.Rows++
			}
			hasIface[taskID] = true
		}
		legacyRows.Close()
	}
	// 非接口信号：凭据、组件、资产。
	otherRows, err := s.m.pg.QueryContext(ctx, `SELECT task_id, kind, key, value FROM task_intel WHERE kind IN ('credential','component','asset')`)
	if err == nil {
		for otherRows.Next() {
			var taskID int64
			var kind, key, value string
			if otherRows.Scan(&taskID, &kind, &key, &value) != nil {
				continue
			}
			meta := idx.Tasks[taskID]
			if meta == nil {
				continue
			}
			switch kind {
			case db.IntelKindCredential:
				mk := db.IntelMatchKey(kind, key)
				if mk == "" {
					continue
				}
				feat := "cred|" + strings.ToLower(mk)
				idx.ByFeature[feat] = append(idx.ByFeature[feat], indexPosting{TaskID: taskID, ProjectID: meta.ProjectID,
					Kind: kind, Feature: feat, Value: value, RefKey: key})
				idx.CredByTask[taskID] = append(idx.CredByTask[taskID], mk)
				idx.Rows++
			case db.IntelKindComponent:
				mk := strings.ToLower(strings.TrimSpace(db.IntelMatchKey(kind, key)))
				if mk == "" {
					continue
				}
				feat := "comp|" + mk
				idx.ByFeature[feat] = append(idx.ByFeature[feat], indexPosting{TaskID: taskID, ProjectID: meta.ProjectID,
					Kind: kind, Feature: feat, Value: value, RefKey: key})
				idx.CompByTask[taskID] = append(idx.CompByTask[taskID], mk)
				idx.Rows++
			case db.IntelKindAsset:
				host := key
				if i := strings.LastIndex(host, ":"); i > 0 {
					host = host[:i]
				}
				host = strings.ToLower(strings.TrimSpace(host))
				if host == "" {
					continue
				}
				feat := endpointHostFeature(host)
				idx.ByFeature[feat] = append(idx.ByFeature[feat], indexPosting{TaskID: taskID, ProjectID: meta.ProjectID,
					Kind: kind, Host: host, Feature: feat, Value: value, RefKey: key})
				idx.Rows++
			}
		}
		otherRows.Close()
	}
	idx.BuildMs = time.Since(start).Milliseconds()
	return idx, nil
}

func (idx *taskMatchIndex) addEndpointPosting(it db.TaskInterface) {
	features := []string{
		endpointExactFeature(it.Host, it.Method, it.Path),
		endpointShapeFeature(it.Method, it.Path),
		endpointPathFeature(it.Path),
	}
	if hf := endpointHostFeature(it.Host); hf != "" {
		features = append(features, hf)
	}
	if fam := endpointFamily(it.Path); fam != "" {
		features = append(features, endpointFamilyFeature(fam))
	}
	seen := map[string]bool{}
	for _, f := range features {
		if f == "" || seen[f] {
			continue
		}
		seen[f] = true
		idx.ByFeature[f] = append(idx.ByFeature[f], indexPosting{
			TaskID: it.TaskID, ProjectID: it.ProjectID, Kind: db.IntelKindEndpoint,
			Host: it.Host, Method: strings.ToLower(it.Method), Path: it.Path, Purpose: it.Purpose,
			Value: it.URL, Params: it.Params, Feature: f, RefKey: it.Host + "|" + it.Method + "|" + it.Path,
		})
	}
}

type indexAnchorView struct {
	hmp      map[string]bool
	mp       map[string]bool
	path     map[string]bool
	fam      map[string]bool
	host     map[string]bool
	paramsBy map[string]map[string]bool
}

func newIndexAnchorView(ifaces []db.TaskInterface, intel []db.IntelKeyRef) *indexAnchorView {
	v := &indexAnchorView{
		hmp: map[string]bool{}, mp: map[string]bool{}, path: map[string]bool{},
		fam: map[string]bool{}, host: map[string]bool{}, paramsBy: map[string]map[string]bool{},
	}
	for _, it := range ifaces {
		method := strings.ToLower(strings.TrimSpace(it.Method))
		path := strings.TrimSpace(it.Path)
		if path == "" {
			continue
		}
		v.hmp[endpointExactFeature(it.Host, method, path)] = true
		v.mp[endpointShapeFeature(method, path)] = true
		v.path[endpointPathFeature(path)] = true
		if fam := endpointFamily(path); fam != "" {
			v.fam[fam] = true
		}
		if it.Host != "" {
			v.host[strings.ToLower(strings.TrimSpace(it.Host))] = true
		}
		key := endpointShapeFeature(method, path)
		if v.paramsBy[key] == nil {
			v.paramsBy[key] = map[string]bool{}
		}
		for _, p := range it.Params {
			if p = strings.ToLower(strings.TrimSpace(p)); p != "" {
				v.paramsBy[key][p] = true
			}
		}
	}
	// 手动探针/没有按主机接口时，用 task_intel 键补锚点特征（host 未知）。
	for _, k := range intel {
		switch strings.ToLower(strings.TrimSpace(k.Kind)) {
		case db.IntelKindEndpoint:
			method, path := splitEndpointKey(k.Key)
			if path == "" {
				continue
			}
			v.mp[endpointShapeFeature(method, path)] = true
			v.path[endpointPathFeature(path)] = true
			if fam := endpointFamily(path); fam != "" {
				v.fam[fam] = true
			}
		case db.IntelKindAsset:
			host := strings.ToLower(strings.TrimSpace(k.Key))
			if i := strings.LastIndex(host, ":"); i > 0 {
				host = host[:i]
			}
			if host != "" {
				v.host[host] = true
			}
		}
	}
	return v
}

// queryReaderLinksIndexed 是新的机械比对入口：内存特征索引查询 + 强弱打分 +
// 证据签名过滤 + 截断后落候选。
func (s *Server) queryReaderLinksIndexed(ctx context.Context, projectID, anchorTaskID int64, anchorIfaces []db.TaskInterface, anchorIntel []db.IntelKeyRef, cross bool, limit, gate int) (readerLinkQuery, error) {
	q := readerLinkQuery{Indexed: true}
	if len(anchorIfaces) == 0 && len(anchorIntel) == 0 {
		return q, nil
	}
	idx, err := s.getTaskMatchIndex(ctx, false)
	if err != nil {
		return q, err
	}
	q.IndexBuildMs = idx.BuildMs
	q.IndexRows = idx.Rows
	queryStart := time.Now()
	a := newIndexAnchorView(anchorIfaces, anchorIntel)
	taskHits := map[int64]map[string]readerLinkHit{}
	addHit := func(taskID int64, h readerLinkHit) {
		if taskHits[taskID] == nil {
			taskHits[taskID] = map[string]readerLinkHit{}
		}
		k := h.Kind + "\x00" + strings.ToLower(h.Host) + "\x00" + h.Key + "\x00" + h.Match
		if old, ok := taskHits[taskID][k]; ok && old.Score >= h.Score {
			return
		}
		taskHits[taskID][k] = h
	}
	queryFeature := func(feature string, fn func(indexPosting)) {
		if feature == "" || len(feature) < 3 {
			return
		}
		for _, p := range idx.ByFeature[feature] {
			meta := idx.Tasks[p.TaskID]
			if meta == nil || p.TaskID == anchorTaskID || !indexCandidateAllowed(s, meta, projectID, cross) {
				continue
			}
			fn(p)
		}
	}
	// endpoint 候选：按 exact / same_shape / path / family 特征召回，再按锚点视图分档。
	endpointSeen := map[int64]map[string]bool{}
	considerEndpoint := func(p indexPosting) {
		tier := ""
		score := 0.0
		switch {
		case a.hmp[endpointExactFeature(p.Host, p.Method, p.Path)]:
			tier, score = "exact", readerMatchExactScore
		case a.mp[endpointShapeFeature(p.Method, p.Path)]:
			tier, score = "same_shape", readerMatchSameShapeScore
		case a.path[endpointPathFeature(p.Path)]:
			tier, score = "same_path", readerMatchSamePathScore
		case endpointFamily(p.Path) != "" && a.fam[endpointFamily(p.Path)]:
			tier, score = "similar", readerMatchSimilarScore
		default:
			return
		}
		if endpointSeen[p.TaskID] == nil {
			endpointSeen[p.TaskID] = map[string]bool{}
		}
		if endpointSeen[p.TaskID][p.RefKey] {
			return
		}
		endpointSeen[p.TaskID][p.RefKey] = true
		bonus := 0.0
		if tier == "exact" || tier == "same_shape" {
			if ap := a.paramsBy[endpointShapeFeature(p.Method, p.Path)]; len(ap) > 0 {
				shared := 0
				for _, pn := range p.Params {
					if ap[strings.ToLower(strings.TrimSpace(pn))] {
						shared++
					}
				}
				bonus = float64(shared) * readerMatchParamBonusPer
				if bonus > readerMatchParamBonusCap {
					bonus = readerMatchParamBonusCap
				}
			}
		}
		addHit(p.TaskID, readerLinkHit{
			Kind: db.IntelKindEndpoint, Key: strings.ToUpper(p.Method) + " " + p.Path, MatchKey: p.Path,
			Host: p.Host, Purpose: p.Purpose, Value: p.Value, Score: score + bonus, Match: tier,
		})
	}
	for f := range a.hmp {
		queryFeature(f, considerEndpoint)
	}
	for f := range a.mp {
		queryFeature(f, considerEndpoint)
	}
	for f := range a.path {
		queryFeature(f, considerEndpoint)
	}
	for fam := range a.fam {
		queryFeature(endpointFamilyFeature(fam), considerEndpoint)
	}
	// 同主机信号（cross-host 的 same_shape 不能拿到这个 8 分）。
	for h := range a.host {
		queryFeature(endpointHostFeature(h), func(p indexPosting) {
			if p.Kind == db.IntelKindEndpoint {
				addHit(p.TaskID, readerLinkHit{Kind: db.IntelKindAsset, Key: h, Match: "same_host", Score: readerMatchSameHostScore})
			}
		})
	}
	// 凭据/组件/资产信号。
	for _, k := range anchorIntel {
		kind := strings.ToLower(strings.TrimSpace(k.Kind))
		switch kind {
		case db.IntelKindCredential:
			mk := db.IntelMatchKey(kind, k.Key)
			queryFeature("cred|"+strings.ToLower(mk), func(p indexPosting) {
				addHit(p.TaskID, readerLinkHit{Kind: db.IntelKindCredential, Key: p.RefKey, Value: p.Value,
					Match: "credential", Score: readerMatchCredentialScore})
			})
		case db.IntelKindComponent:
			mk := db.IntelMatchKey(kind, k.Key)
			queryFeature("comp|"+strings.ToLower(mk), func(p indexPosting) {
				addHit(p.TaskID, readerLinkHit{Kind: db.IntelKindComponent, Key: p.RefKey, Value: p.Value,
					Match: "component", Score: readerMatchComponentScore})
			})
		}
	}
	q.IndexQueryUs = time.Since(queryStart).Microseconds()

	cands := make([]readerLinkCandidate, 0, len(taskHits))
	for taskID, hitsMap := range taskHits {
		meta := idx.Tasks[taskID]
		if meta == nil {
			continue
		}
		hits := make([]readerLinkHit, 0, len(hitsMap))
		for _, h := range hitsMap {
			hits = append(hits, h)
		}
		score, parts := scoreIndexedHits(hits)
		if score <= 0 {
			continue
		}
		c := readerLinkCandidate{TaskID: taskID, TaskName: meta.Name, ProjectID: meta.ProjectID,
			FindingCount: meta.Findings, IntentCount: meta.Intents, Hits: hits,
			MatchScore: score, ScoreParts: scorePartsIndexed(parts),
			MatchStrength: indexStrength(score)}
		for _, h := range hits {
			if h.Match == "exact" || h.Match == "same_shape" || h.Match == "same_path" || h.Match == "similar" {
				c.HitCount++
				if h.Match == "exact" {
					c.ExactHits++
				} else {
					c.FuzzyHits++
				}
			}
		}
		if c.HitCount == 0 {
			continue
		}
		cands = append(cands, c)
	}
	minScore := readerLinkMinScoreSameProject
	if cross {
		minScore = readerLinkMinScoreCrossProject
	}
	if gate > 0 {
		minScore = gate
	}
	// 过滤已判过且证据没变的配对；新证据可重新进入候选。
	if anchorTaskID > 0 {
		links, lerr := s.m.pg.TaskIntelLinksForTask(ctx, anchorTaskID)
		if lerr == nil {
			kept := cands[:0]
			for _, c := range cands {
				sig := readerEvidenceSignature(c.Hits)
				c.EvidenceSig = sig
				if l, ok := links[c.TaskID]; ok && (l.Decision == "adopted" || l.Decision == "dismissed") &&
					l.JudgedSig != "" && l.JudgedSig == sig {
					q.PairedDropped++
					continue
				}
				kept = append(kept, c)
			}
			cands = kept
		}
	}
	// 低于门槛只计数，不写任何屏蔽标记。
	qualified := cands[:0]
	for _, c := range cands {
		if c.MatchScore < float64(minScore) {
			q.WeakDropped++
			continue
		}
		qualified = append(qualified, c)
	}
	sort.SliceStable(qualified, func(i, j int) bool {
		if qualified[i].MatchScore != qualified[j].MatchScore {
			return qualified[i].MatchScore > qualified[j].MatchScore
		}
		if qualified[i].HitCount != qualified[j].HitCount {
			return qualified[i].HitCount > qualified[j].HitCount
		}
		return qualified[i].TaskID < qualified[j].TaskID
	})
	if limit > 0 && len(qualified) > limit {
		qualified = qualified[:limit]
	}
	q.Cands = qualified
	if anchorTaskID > 0 && projectID > 0 {
		for _, c := range qualified {
			raw, _ := json.Marshal(c.Hits)
			_, _, _ = s.m.pg.SaveCandidateIntelLink(ctx, db.TaskIntelLink{
				ProjectID: projectID, TaskID: anchorTaskID, RelatedTaskID: c.TaskID,
				Reason: fmt.Sprintf("特征索引机械分 %s，命中 %d 条，待阅读者读图判定", c.ScoreParts, c.HitCount),
				Matched: raw, MatchStrength: c.MatchStrength, MatchScore: c.MatchScore,
				MatchHits: c.HitCount, EvidenceSig: c.EvidenceSig,
			})
		}
	}
	return q, nil
}

// indexCandidateAllowed 实现比对范围：候选必须是正在运行或已收官且可被阅读者
// 阅读的任务；跨项目额外要求目标任务对读者可见，且不能是排队/暂停任务。
func indexCandidateAllowed(s *Server, meta *indexTaskMeta, anchorProjectID int64, cross bool) bool {
	if meta == nil || meta.TaskID <= 0 || meta.ProjectID <= 0 {
		return false
	}
	if cross {
		if meta.ProjectID == anchorProjectID || !meta.ReaderVisible {
			return false
		}
	} else if meta.ProjectID != anchorProjectID {
		return false
	}
	if meta.Status == "failed" {
		return false
	}
	if meta.Terminal {
		// 已收官：必须允许阅读者看（同项目也一样，V16 起任务级 reader_visible 是硬闸）。
		return meta.ReaderVisible
	}
	if meta.Queued || meta.Paused {
		return false
	}
	return s.taskLive(meta.TaskID)
}

func scoreIndexedHits(hits []readerLinkHit) (float64, map[string]int) {
	order := append([]readerLinkHit(nil), hits...)
	sort.SliceStable(order, func(i, j int) bool { return order[i].Score > order[j].Score })
	caps := map[string]float64{
		"exact": readerMatchExactCap, "same_shape": readerMatchSameShapeCap,
		"same_path": readerMatchSamePathCap, "similar": readerMatchSimilarCap,
		"same_host": readerMatchSameHostScore, "credential": readerMatchCredentialCap,
		"component": readerMatchComponentCap,
	}
	used := map[string]float64{}
	counts := map[string]int{}
	total := 0.0
	for _, h := range order {
		key := h.Match
		capv, ok := caps[key]
		if !ok {
			if h.Kind == db.IntelKindAsset {
				key, capv = "same_host", readerMatchSameHostScore
			} else if h.Kind == db.IntelKindCredential {
				key, capv = "credential", readerMatchCredentialCap
			} else if h.Kind == db.IntelKindComponent {
				key, capv = "component", readerMatchComponentCap
			} else {
				continue
			}
		}
		left := capv - used[key]
		if left <= 0 {
			continue
		}
		add := h.Score
		if add > left {
			add = left
		}
		if add <= 0 {
			continue
		}
		used[key] += add
		total += add
		counts[key]++
	}
	if total > 100 {
		total = 100
	}
	return total, counts
}

func scorePartsIndexed(counts map[string]int) string {
	labels := []struct{ key, label string }{
		{"exact", "同主机同接口"}, {"same_shape", "同接口异主机"}, {"same_path", "同路径异方法"},
		{"similar", "同路径族"}, {"same_host", "同主机"}, {"credential", "凭据"}, {"component", "组件"},
	}
	parts := make([]string, 0, len(labels))
	for _, l := range labels {
		if n := counts[l.key]; n > 0 {
			parts = append(parts, fmt.Sprintf("%s%d条", l.label, n))
		}
	}
	if len(parts) == 0 {
		return "无有效信号"
	}
	return strings.Join(parts, " ")
}

func indexStrength(score float64) string {
	switch {
	case score >= readerMatchStrongThreshold:
		return "strong"
	case score >= readerMatchMediumThreshold:
		return "medium"
	default:
		return "weak"
	}
}

// taskIntelRowsForIndex 把任务的接口 + 非接口 intel 汇总为锚点特征输入。
func (s *Server) anchorIndexInput(ctx context.Context, taskID int64) ([]db.TaskInterface, []db.IntelKeyRef, error) {
	ifaces, err := s.m.pg.ListTaskInterfaces(ctx, taskID)
	if err != nil {
		return nil, nil, err
	}
	rows, err := s.m.pg.TaskIntelForTask(ctx, taskID)
	if err != nil {
		return nil, nil, err
	}
	keys := make([]db.IntelKeyRef, 0, len(rows))
	for _, r := range rows {
		if r.Kind == db.IntelKindEndpoint {
			continue // 接口面优先用按主机接口表；兼容旧数据由索引构建侧处理
		}
		keys = append(keys, db.IntelKeyRef{Kind: r.Kind, Key: r.Key})
	}
	// 没有 task_interfaces 时，从旧 task_intel endpoint 行补锚点接口（host 空或取 detail hosts）。
	if len(ifaces) == 0 {
		for _, r := range rows {
			if r.Kind != db.IntelKindEndpoint {
				continue
			}
			method, path := splitEndpointKey(r.Key)
			if path == "" || path == "/" {
				continue
			}
			var d struct {
				Hosts   []string `json:"hosts"`
				Purpose string   `json:"purpose"`
				Params  []string `json:"params"`
			}
			_ = json.Unmarshal(r.Detail, &d)
			hosts := d.Hosts
			if len(hosts) == 0 {
				hosts = []string{""}
			}
			for _, h := range hosts {
				ifaces = append(ifaces, db.TaskInterface{TaskID: taskID, Host: strings.ToLower(strings.TrimSpace(h)),
					Method: method, Path: path, Purpose: d.Purpose, Params: d.Params, URL: r.Value})
			}
		}
	}
	return ifaces, keys, nil
}

// readerMatchIndexDebug 给验收/排障用的索引摘要（不含具体业务数据）。
func (s *Server) readerMatchIndexDebug(ctx context.Context) map[string]any {
	idx, err := s.getTaskMatchIndex(ctx, false)
	if err != nil || idx == nil {
		return map[string]any{"error": fmt.Sprint(err)}
	}
	return map[string]any{
		"rows":       idx.Rows,
		"tasks":      len(idx.Tasks),
		"features":   len(idx.ByFeature),
		"build_ms":   idx.BuildMs,
		"built_at":   idx.BuiltAt.Format(time.RFC3339),
		"postings":   countIndexPostings(idx),
		"cache_ttl":  readerIndexTTL.String(),
	}
}

func countIndexPostings(idx *taskMatchIndex) int {
	n := 0
	for _, list := range idx.ByFeature {
		n += len(list)
	}
	return n
}

// readerLinkQueryIndexedDebugString 只用于日志。
func readerLinkQueryIndexedDebugString(q readerLinkQuery) string {
	return "indexed=" + strconv.FormatBool(q.Indexed) + " rows=" + strconv.Itoa(q.IndexRows) +
		" query_us=" + strconv.FormatInt(q.IndexQueryUs, 10)
}

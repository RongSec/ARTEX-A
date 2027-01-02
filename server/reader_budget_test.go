package server

import (
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

func TestReaderBudgetsFollowLLMConfig(t *testing.T) {
	promptTokens := 2200
	small := readerJudgeTotalRunesForConfig(32000, 4096, promptTokens)
	medium := readerJudgeTotalRunesForConfig(128000, 8192, promptTokens)
	large := readerJudgeTotalRunesForConfig(256000, 16384, promptTokens)
	if !(small < medium && medium < large) {
		t.Fatalf("裁判预算应随上下文窗口单调增长：small=%d medium=%d large=%d", small, medium, large)
	}
	if small < readerJudgeMinTotalRunes {
		t.Fatalf("小窗口预算不应低于下限：%d < %d", small, readerJudgeMinTotalRunes)
	}
	// 128K/8K 输出这一常见配置下，单任务大致落在原 36k 基线附近。
	perTask := medium / 2
	if perTask < 28000 || perTask > 46000 {
		t.Fatalf("128K 窗口下单任务预算异常：%d", perTask)
	}
	// 输出上限调大时，留给输入的预算必须变小。
	outSmall := readerJudgeTotalRunesForConfig(128000, 4096, promptTokens)
	outLarge := readerJudgeTotalRunesForConfig(128000, 32768, promptTokens)
	if outSmall <= outLarge {
		t.Fatalf("输出上限变大应压缩输入视图预算：out4096=%d out32768=%d", outSmall, outLarge)
	}

	gSmall := readerGraphToolBudgetRunesForConfig(32000, 4096)
	gMedium := readerGraphToolBudgetRunesForConfig(128000, 8192)
	gLarge := readerGraphToolBudgetRunesForConfig(256000, 16384)
	if !(gSmall < gMedium && gMedium < gLarge) {
		t.Fatalf("读图预算应随上下文窗口增长：small=%d medium=%d large=%d", gSmall, gMedium, gLarge)
	}
	if gSmall < 3000 {
		t.Fatalf("读图预算不应低于下限：%d", gSmall)
	}
}

func TestReaderJudgeViewLimitsScaleWithBudget(t *testing.T) {
	base := readerJudgeViewLimitsForBudget(readerJudgeViewMaxRunes)
	small := readerJudgeViewLimitsForBudget(12000)
	large := readerJudgeViewLimitsForBudget(120000)
	if small.Quotas["finding"] >= base.Quotas["finding"] || base.Quotas["finding"] >= large.Quotas["finding"] {
		t.Fatalf("节点配额应随预算缩放：small=%d base=%d large=%d",
			small.Quotas["finding"], base.Quotas["finding"], large.Quotas["finding"])
	}
	if small.MaxEdges >= base.MaxEdges || base.MaxEdges >= large.MaxEdges {
		t.Fatalf("边配额应随预算缩放：small=%d base=%d large=%d", small.MaxEdges, base.MaxEdges, large.MaxEdges)
	}
	if small.NodeBodyMax > base.NodeBodyMax || base.NodeBodyMax > large.NodeBodyMax {
		t.Fatalf("节点正文限长应随预算增大：small=%d base=%d large=%d", small.NodeBodyMax, base.NodeBodyMax, large.NodeBodyMax)
	}
	// 极端配置不能产生负值或失控值。
	tiny := readerJudgeViewLimitsForBudget(4000)
	if tiny.Quotas["finding"] < 6 || tiny.MaxEdges < 24 || tiny.NodeBodyMax < 140 {
		t.Fatalf("极小预算越界：%+v", tiny)
	}
	huge := readerJudgeViewLimitsForBudget(4000000)
	if huge.Quotas["finding"] > 180 || huge.MaxEdges > 500 || huge.NodeBodyMax > 520 {
		t.Fatalf("极大预算越界：%+v", huge)
	}
}

func TestReaderJudgeViewHonorsDynamicBudget(t *testing.T) {
	in := readerJudgeViewInput{
		TaskID: 9001, TaskName: "动态预算单测", TaskStatus: "running",
		Goal:       "验证按模型配置动态裁剪裁判视图",
		KindCounts: map[string]int{}, IntelCounts: map[string]int{},
	}
	for i := 1; i <= 120; i++ {
		kind := db.KindFinding
		if i%3 == 0 {
			kind = db.KindFact
		}
		in.KindCounts[kind]++
		in.TotalNodes++
		in.Nodes = append(in.Nodes, readerJudgeNode{
			ID: int64(i), Kind: kind, State: "done",
			Body: fmt.Sprintf("节点正文-%d：%s", i, strings.Repeat("证据", 220)),
		})
	}
	for i := 1; i < 40; i++ {
		in.Edges = append(in.Edges, readerJudgeEdge{Src: int64(i), Rel: "yields", Dst: int64(i + 1)})
		in.TotalEdges++
	}
	for i := 1; i <= 100; i++ {
		in.TotalIntels++
		in.IntelCounts[db.IntelKindEndpoint]++
		in.IntelLines = append(in.IntelLines, readerJudgeIntel{
			Kind: db.IntelKindEndpoint, Key: fmt.Sprintf("GET /api/dyn/%d", i), Detail: strings.Repeat("接口用途", 30),
		})
	}
	small := buildReaderJudgeViewTextWithBudget(in, 12000)
	large := buildReaderJudgeViewTextWithBudget(in, 72000)
	if rc := utf8.RuneCountInString(small); rc > 12000 {
		t.Fatalf("小预算视图超限：%d > 12000", rc)
	}
	if rc := utf8.RuneCountInString(large); rc > 72000 {
		t.Fatalf("大预算视图超限：%d > 72000", rc)
	}
	for name, out := range map[string]string{"小预算": small, "大预算": large} {
		for _, want := range []string{"代表节点", "相关边", "情报明细", "有界视图裁剪统计", "before_id"} {
			if !strings.Contains(out, want) {
				t.Fatalf("%s视图缺少 %q:\n%s", name, want, out)
			}
		}
	}
	if utf8.RuneCountInString(large) <= utf8.RuneCountInString(small) {
		t.Fatalf("大预算视图应包含更多证据：small=%d large=%d",
			utf8.RuneCountInString(small), utf8.RuneCountInString(large))
	}
	if !strings.Contains(large, "GET /api/dyn/60") && !strings.Contains(large, "GET /api/dyn/50") {
		t.Fatalf("大预算应能纳入更靠后的定向情报:\n%s", clipText(large, 1200))
	}
}

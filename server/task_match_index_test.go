package server

import "testing"

func TestReaderEvidenceSignatureStableAcrossPresentationChanges(t *testing.T) {
	base := []readerLinkHit{
		{Kind: "endpoint", Key: "GET /api/orders", Host: "192.168.225.28:19080", Match: "exact", Score: 40, Purpose: "查询订单列表", Value: "http://192.168.225.28:19080/api/orders"},
		{Kind: "endpoint", Key: "POST /api/orders/export", Host: "192.168.225.28:19080", Match: "exact", Score: 40, Purpose: "导出订单", Value: "http://192.168.225.28:19080/api/orders/export"},
	}
	renamed := []readerLinkHit{
		{Kind: "endpoint", Key: "GET /api/orders", Host: "192.168.225.28:19080", Match: "exact", Score: 46, Purpose: "订单列表查询接口（异步增强后的文案）", Value: "http://192.168.225.28:19080/api/orders?x=1"},
		{Kind: "endpoint", Key: "POST /api/orders/export", Host: "192.168.225.28:19080", Match: "exact", Score: 40, Purpose: "订单数据导出接口", Value: "http://192.168.225.28:19080/api/orders/export"},
	}
	if a, b := readerEvidenceSignature(base), readerEvidenceSignature(renamed); a != b {
		t.Fatalf("purpose/value/score changes should not change signature: %s vs %s", a, b)
	}
	// 顺序无关。
	rev := []readerLinkHit{base[1], base[0]}
	if a, b := readerEvidenceSignature(base), readerEvidenceSignature(rev); a != b {
		t.Fatalf("hit order should not change signature: %s vs %s", a, b)
	}
	// 新增一条接口命中必须触发新签名（新证据可重新进入候选/补判）。
	added := append(append([]readerLinkHit(nil), base...), readerLinkHit{Kind: "endpoint", Key: "POST /api/auth/login", Host: "192.168.225.28:19080", Match: "exact", Score: 40})
	if readerEvidenceSignature(base) == readerEvidenceSignature(added) {
		t.Fatal("new hit should change signature")
	}
}

func TestScoreIndexedHitsStrengthTiers(t *testing.T) {
	// 2027-01-02 下调单项分值：单条同主机同接口 18 分，不再直接达到同项目门槛 24。
	if s, _ := scoreIndexedHits([]readerLinkHit{{Kind: "endpoint", Match: "exact", Score: readerMatchExactScore}}); s != 18 || indexStrength(s) != "weak" || s >= readerLinkMinScoreSameProject {
		t.Fatalf("single exact should be weak below threshold: score=%v strength=%s threshold=%v", s, indexStrength(s), readerLinkMinScoreSameProject)
	}
	// 同主机同接口 2 条：18+18=36 → strong（>=36）。
	strongHits := []readerLinkHit{
		{Kind: "endpoint", Match: "exact", Score: readerMatchExactScore},
		{Kind: "endpoint", Match: "exact", Score: readerMatchExactScore},
	}
	if s, _ := scoreIndexedHits(strongHits); s != 36 || indexStrength(s) != "strong" {
		t.Fatalf("strong hits got score=%v strength=%s", s, indexStrength(s))
	}
	// 同主机同接口 1 条 + 同接口异主机 1 条：18+10=28 → medium（24..35）。
	mediumHits := []readerLinkHit{
		{Kind: "endpoint", Match: "exact", Score: readerMatchExactScore},
		{Kind: "endpoint", Match: "same_shape", Score: readerMatchSameShapeScore},
	}
	if s, _ := scoreIndexedHits(mediumHits); s != 28 || indexStrength(s) != "medium" {
		t.Fatalf("medium hits got score=%v strength=%s", s, indexStrength(s))
	}
	// 同接口异主机 2 条：10+10=20 → weak，低于同项目门槛 24。
	weakHits := []readerLinkHit{
		{Kind: "endpoint", Match: "same_shape", Score: readerMatchSameShapeScore},
		{Kind: "endpoint", Match: "same_shape", Score: readerMatchSameShapeScore},
	}
	if s, _ := scoreIndexedHits(weakHits); s != 20 || indexStrength(s) != "weak" || s >= readerLinkMinScoreSameProject {
		t.Fatalf("weak hits got score=%v strength=%s", s, indexStrength(s))
	}
	// 单条同主机同接口 18 低于同项目 24；同项目 24 / 跨项目 36 分档。
	if readerMatchExactScore >= readerLinkMinScoreSameProject || readerLinkMinScoreSameProject >= readerLinkMinScoreCrossProject {
		t.Fatalf("threshold alignment unexpected: exact=%v same=%v cross=%v", readerMatchExactScore, readerLinkMinScoreSameProject, readerLinkMinScoreCrossProject)
	}
	if readerMatchStrongThreshold != readerLinkMinScoreCrossProject {
		t.Fatalf("strong threshold should equal cross-project gate: %v vs %v", readerMatchStrongThreshold, readerLinkMinScoreCrossProject)
	}
}

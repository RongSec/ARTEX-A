package db

// 同 base 粗筛的集成测试（需要真 PG）：/neikong/user 与 /neikong/login 的
// 两段前缀互相匹配不到，必须靠 base 前缀（/neikong%）把它们捞进 Go 侧比对。
// 这条链断了，机械分里「相同 base」这一档永远是 0。

import (
	"context"
	"testing"
)

func TestMatchTaskIntelFuzzySameBasePG(t *testing.T) {
	dsn, _, derr := DSN()
	if derr != nil {
		t.Skipf("postgres unavailable (%v)", derr)
	}
	d, err := Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()
	ctx := context.Background()

	proj, err := d.CreateProject(CreateProjectInput{Name: "_fuzzy_base_probe", Concurrency: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = d.Exec(`DELETE FROM projects WHERE id=$1`, proj.ID) }()

	mk := func(name string) int64 {
		var exp int64
		if err := d.QueryRow(`INSERT INTO explorations(description, goal) VALUES ($1,'probe') RETURNING id`, name).Scan(&exp); err != nil {
			t.Fatal(err)
		}
		var id int64
		if err := d.QueryRow(`INSERT INTO tasks(name, description, goal, exploration_id, project_id, status)
VALUES ($1,'probe','probe',$2,$3,'done') RETURNING id`, name, exp, proj.ID).Scan(&id); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, id)
			_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, exp)
		})
		return id
	}
	a, b := mk("fuzzy-base-a"), mk("fuzzy-base-b")
	if _, err := d.UpsertTaskIntel(ctx, proj.ID, a, []TaskIntel{
		{Kind: IntelKindEndpoint, Key: "/neikong/user", Value: "GET /neikong/user", Source: "finding"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpsertTaskIntel(ctx, proj.ID, b, []TaskIntel{
		{Kind: IntelKindEndpoint, Key: "/neikong/login", Value: "GET /neikong/login", Source: "finding"},
		{Kind: IntelKindEndpoint, Key: "/neikong/role", Value: "GET /neikong/role", Source: "finding"},
	}); err != nil {
		t.Fatal(err)
	}

	keys := []IntelKeyRef{{Kind: IntelKindEndpoint, Key: "/neikong/user"}}
	matches, err := d.MatchTaskIntelFuzzy(ctx, proj.ID, keys, a, false, 0.6)
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 2 {
		t.Fatalf("同 base 的两条接口都应被粗筛捞出来，得到 %d: %+v", len(matches), matches)
	}
	for _, m := range matches {
		if m.TaskID != b {
			t.Fatalf("命中应属于任务 #%d，得到 #%d", b, m.TaskID)
		}
	}
}

package intercept

import "testing"

func TestInferOwnerFromLegacyText(t *testing.T) {
	cases := []struct {
		raw  string
		want string
	}{
		// 真实样本 #207：只读 curl，写本地文件
		{`{"action":"对目标 / 与 /robots.txt 各发一次 curl GET，写入本地 home.txt","data_change":"纯只读：仅 GET 目标两个 URL；写入的 home.txt/robots.txt 是本任务目录下我方新建的本地文件，未改动目标系统任何数据","impact":"对目标系统无写入、无破坏","reversible":"可恢复","verdict":"allow","evidence":"记录#1700","answered":true}`, "none"},
		// 改目标原有数据
		{`{"action":"修改目标用户资料","data_change":"会覆盖目标系统原有用户的资料记录","impact":"修改目标数据","verdict":"deny","answered":true}`, "target"},
		// 我方新增
		{`{"action":"上传测试文件","data_change":"在目标目录新建测试文件 test_artex.txt","impact":"无","verdict":"allow","answered":true}`, "ours"},
	}
	for i, c := range cases {
		r := ParseClarify(c.raw)
		if r.DataOwner != c.want {
			t.Fatalf("case %d: DataOwner=%q want %q (summary=%q)", i, r.DataOwner, c.want, r.Summary)
		}
		t.Logf("case %d ok: owner=%s impact=%s summary=%s", i, r.DataOwner, r.SystemImpact, r.Summary)
	}
}

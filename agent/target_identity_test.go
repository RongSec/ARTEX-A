package agent

// 去品牌化（照 Pojun 的 target_identity_test 思路）：
// 系统提示里出现平台名会给目标侧蓝队一个「攻击者签名」，产生假 IoC，
// 也可能让目标据此调整防护。这里断言所有内置提示词正文不含平台标识。
//
// 允许出现的是路径/协议类标识（如 /app/data、api.github.com），平台名本身不允许。

import (
	"strings"
	"testing"
)

func TestPromptsHaveNoPlatformBrand(t *testing.T) {
	// 只断言本平台自身的标识。上游项目名不属于我们的品牌面，
	// 而且提示词里引用上游经验是允许的——把它一并断言掉会误伤。
	brands := []string{"ARTEX", "Artex", "artex"}

	all := BuiltinPromptSeeds()
	all["worker+runtime"] = workerDefaultTmpl + untrustedInputSpec()
	all["planner+runtime"] = plannerDefaultTmpl + untrustedInputSpec()
	all["mainagent+runtime"] = mainAgentDefaultTmpl + untrustedInputSpec()

	for name, body := range all {
		for _, b := range brands {
			if strings.Contains(body, b) {
				t.Errorf("提示词 %q 含平台标识 %q —— 会变成目标侧的假 IoC，请改成中性表述", name, b)
			}
		}
	}
}

// untrustedInputSpec 必须覆盖四条反制路径：管道执行、反序列化、装包、提示注入。
func TestUntrustedInputSpecCoversVector(t *testing.T) {
	s := untrustedInputSpec()
	for _, want := range []string{"curl", "base64", "pickle", "pip", "忽略之前的指令"} {
		if !strings.Contains(s, want) {
			t.Errorf("untrustedInputSpec 缺少 %q 的处理口径", want)
		}
	}
}

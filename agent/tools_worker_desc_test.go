package agent

import (
	"strings"
	"testing"
)

func TestWorkerToolsDescriptionsDoNotAdvertiseListFacts(t *testing.T) {
	tools := NewToolSet(nil, "worker").WorkerTools()
	seen := map[string]bool{}
	for _, tool := range tools {
		name := tool.Name()
		seen[name] = true
		if name == "list_facts" {
			t.Fatal("worker tool set must not expose list_facts")
		}
		desc := tool.Description()
		if strings.Contains(desc, "list_facts") && !strings.Contains(desc, "没有 list_facts") {
			t.Fatalf("%s description still advertises unavailable list_facts: %s", name, desc)
		}
	}
	for _, name := range []string{"list_findings", "node_detail"} {
		if !seen[name] {
			t.Fatalf("worker tools missing %s", name)
		}
	}
	for _, tool := range tools {
		if (tool.Name() == "list_findings" || tool.Name() == "node_detail") &&
			!strings.Contains(tool.Description(), "没有 list_facts") {
			t.Fatalf("%s description should state worker has no list_facts: %s", tool.Name(), tool.Description())
		}
	}
}

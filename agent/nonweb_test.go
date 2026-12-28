package agent

import (
	"strings"
	"testing"
)

func TestNonWebArtifactToolsBindingsAndRouting(t *testing.T) {
	seeds := BuiltinToolSeeds()
	got := map[string][]string{}
	for _, s := range seeds {
		got[s.Key] = s.Agents
	}
	for _, key := range []string{"register_artifact", "list_artifacts"} {
		agents := strings.Join(got[key], ",")
		for _, want := range []string{"mainagent", "planner", "worker"} {
			if !strings.Contains(agents, want) {
				t.Fatalf("%s missing binding to %s: %q", key, want, agents)
			}
		}
	}
	for _, p := range []string{mainAgentSystem("g", "/data", "/work"), workerSystem("", "", "/work", "/run"), plannerSystem("g", "/data", "/work")} {
		for _, want := range []string{"list_artifacts", "register_artifact", "source-code-hunting", "apk-reverse", "firmware", "ics", "先源码/反编译代码审计", "回到源码/反编译代码定位处理逻辑"} {
			if !strings.Contains(p, want) {
				t.Fatalf("prompt missing %q", want)
			}
		}
	}
}

func TestArtifactDiscoverySpecMentionsNewKinds(t *testing.T) {
	s := artifactDiscoverySpec()
	for _, want := range []string{"register_artifact", "源码泄露", "completeness", "app", "firmware", "ics"} {
		if !strings.Contains(s, want) {
			t.Fatalf("artifactDiscoverySpec missing %q", want)
		}
	}
}
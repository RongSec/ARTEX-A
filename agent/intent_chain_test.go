package agent

import (
	"reflect"
	"testing"
)

func TestNodeRefIDs(t *testing.T) {
	got := nodeRefIDs("前提被 #28258 与 fact#28860 否定；忽略 #0、#999999999999999999 和裸 #")
	want := []int64{28258, 28860}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("nodeRefIDs = %v, want %v", got, want)
	}
}

func TestReasonClaimsPremiseInvalid(t *testing.T) {
	for _, s := range []string{"前提已被 #12 否定", "该方向已证伪", "入口已确认，属于死目标"} {
		if !reasonClaimsPremiseInvalid(s) {
			t.Fatalf("expected premise-invalid for %q", s)
		}
	}
	for _, s := range []string{"与 #20 重复，已有更完整替代", "优先级低，排队太久"} {
		if reasonClaimsPremiseInvalid(s) {
			t.Fatalf("unexpected premise-invalid for %q", s)
		}
	}
}

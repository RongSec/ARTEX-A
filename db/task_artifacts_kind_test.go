package db

import "testing"

func TestTaskArtifactKindNormalizeAndValidate(t *testing.T) {
	cases := map[string]string{
		"":               "",
		"source":         "source",
		"code":           "source",
		"apk":            "app",
		"APP":            "app",
		"mini-program":   "miniprogram",
		"wxapkg":         "miniprogram",
		"firmware":       "firmware",
		"iot":            "firmware",
		"ics":            "ics",
		"scada":          "ics",
		"other":          "other",
		"unknown-kind":   "unknown-kind",
	}
	for in, want := range cases {
		if got := NormalizeTaskArtifactKind(in); got != want {
			t.Fatalf("NormalizeTaskArtifactKind(%q)=%q want %q", in, got, want)
		}
	}
	for _, k := range []string{"source", "app", "miniprogram", "firmware", "ics", "other"} {
		if !ValidTaskArtifactKind(k) {
			t.Fatalf("kind %q should be valid", k)
		}
	}
	if ValidTaskArtifactKind("unknown-kind") {
		t.Fatal("unknown-kind should be invalid")
	}
}

func TestSchemaAllowsNonWebArtifactKinds(t *testing.T) {
	for _, want := range []string{"firmware", "ics", "miniprogram", "source"} {
		if !containsFold(schemaSQL, "'"+want+"'") {
			t.Fatalf("schema.sql missing artifact kind %q", want)
		}
	}
}

func containsFold(s, sub string) bool {
	return len(s) >= len(sub) && (func() bool {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	})()
}
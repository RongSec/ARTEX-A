package server

import "testing"

func TestInferArtifactKind(t *testing.T) {
	cases := map[string]string{
		"app.apk":        "app",
		"client.ipa":     "app",
		"mini.wxapkg":    "miniprogram",
		"fw.bin":         "firmware",
		"router.img":     "firmware",
		"plc.l5x":        "ics",
		"src.zip":        "source",
		"readme.txt":     "other",
	}
	for name, want := range cases {
		if got := inferArtifactKind(name); got != want {
			t.Fatalf("inferArtifactKind(%q)=%q want %q", name, got, want)
		}
	}
}
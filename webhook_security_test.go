package main

import (
	"os"
	"strings"
	"testing"
)

func TestPrivateWebhookMode(t *testing.T) {
	for _, m := range []os.FileMode{0644, 0640, 0666, os.ModeDir | 0600, os.ModeSymlink | 0600} {
		if privateHookMode(m) {
			t.Errorf("accepted unsafe mode %v", m)
		}
	}
	if !privateHookMode(0600) || !privateHookMode(0400) {
		t.Fatal("rejected private file")
	}
	for _, s := range []string{"https://", "https://user:password@example.org/h", "http://example.org/h", "https://example.org/h#x"} {
		if _, e := parseHooks(strings.NewReader(s)); e == nil {
			t.Errorf("accepted unsafe URL")
		}
	}
}

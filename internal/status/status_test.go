package status

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Hale-Linux/guard/internal/rules"
)

func TestWrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "guard.json")
	s := New()
	s.Mode, s.Wanted = "watch", "enforce"
	s.Problem = &rules.Text{TR: "ş", EN: "s"}
	s.Rules[rules.Keys-1].Seen = 3
	for range 2 { // the second time it is replaced
		if err := s.Write(path); err != nil {
			t.Fatal(err)
		}
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o644 {
		t.Fatalf("%v, %v", info, err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var got Status
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.Mode != "watch" || got.Problem.TR != "ş" || len(got.Rules) != len(rules.All) || got.Rules[4].ID != "keys" || got.Rules[4].Seen != 3 || !got.Rules[4].Ask {
		t.Errorf("%s", raw)
	}
	left, err := os.ReadDir(dir)
	if err != nil || len(left) != 1 {
		t.Errorf("left behind: %v, %v", left, err)
	}
	if err := s.Write(filepath.Join(dir, "nothing", "guard.json")); err == nil {
		t.Error("it was written into a folder that is not there")
	}
}

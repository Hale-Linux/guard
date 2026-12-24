package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 24, 6, 0, 0, 0, time.UTC)

func TestParse(t *testing.T) {
	for _, c := range []struct{ name, text, wrong string }{
		{"empty object keeps the default", `{}`, ""},
		{"watch", `{"mode":"watch"}`, ""},
		{"enforce", `{"mode":"enforce"}`, ""},
		{"exception", `{"mode":"enforce","allow":[{"rule":"keys","uid":1000,"until":"2026-12-24T07:00:00Z"}]}`, ""},
		{"exception that is over", `{"allow":[{"rule":"keys","uid":1000,"until":"2020-12-24T07:00:00Z"}]}`, ""},
		{"nothing", ``, "EOF"},
		{"half", `{"mode":"enforce"`, "EOF"},
		{"other mode", `{"mode":"off"}`, "mode is"},
		{"empty mode", `{"mode":""}`, "mode is"},
		{"typing error", `{"mod":"enforce"}`, "unknown field"},
		{"wrong type", `{"mode":1}`, "cannot unmarshal"},
		{"two objects", `{"mode":"watch"}{"mode":"enforce"}`, "follows"},
		{"no such rule", `{"allow":[{"rule":"key","uid":1,"until":"2026-12-24T07:00:00Z"}]}`, "no rule"},
		{"rule without exceptions", `{"allow":[{"rule":"disks","uid":1,"until":"2026-12-24T07:00:00Z"}]}`, "no exceptions"},
		{"for ever", `{"allow":[{"rule":"keys","uid":1,"until":"2027-12-24T07:00:00Z"}]}`, "longer than a day"},
		{"negative person", `{"allow":[{"rule":"keys","uid":-1,"until":"2026-12-24T07:00:00Z"}]}`, "cannot unmarshal"},
		{"too many", `{"allow":[` + strings.Repeat(`{"rule":"keys","uid":1,"until":"2026-12-24T07:00:00Z"},`, 32) + `{"rule":"keys","uid":1,"until":"2026-12-24T07:00:00Z"}]}`, "more than"},
	} {
		_, err := Parse([]byte(c.text), now)
		if c.wrong == "" && err != nil {
			t.Errorf("%s: %v", c.name, err)
		} else if c.wrong != "" && (err == nil || !strings.Contains(err.Error(), c.wrong)) {
			t.Errorf("%s: got %v, not something with %q", c.name, err, c.wrong)
		}
	}
}

func TestRead(t *testing.T) {
	owner = uint32(os.Getuid())
	defer func() { owner = 0 }()
	dir := t.TempDir()
	shipped, local := filepath.Join(dir, "shipped"), filepath.Join(dir, "local")
	put := func(path, text string, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	want := func(name, mode string, problem bool) {
		t.Helper()
		c, err := Read(shipped, local, now)
		if c.Mode != mode || (err != nil) != problem {
			t.Errorf("%s: mode %q, problem %v", name, c.Mode, err)
		}
	}
	want("no files at all", Watch, false)
	put(shipped, `{"mode":"enforce"}`, 0o644)
	want("only what Hale ships", Enforce, false)
	put(local, `{"mode":"watch"}`, 0o644)
	want("changed here", Watch, false)
	put(local, `{"allow":[]}`, 0o644)
	want("changed in another way", Enforce, false)
	put(local, `{"mode":"watch","x":1}`, 0o644)
	want("damaged, the shipped settings hold", Enforce, true)
	put(local, `{"mode":"watch"}`, 0o666)
	want("writable by everybody", Enforce, true)
	put(local, strings.Repeat(" ", maxSize)+`{"mode":"watch"}`, 0o644)
	want("too large", Enforce, true)
	put(local, `{"mode":"watch"}`, 0o644)
	owner++
	want("belongs to somebody else", Watch, true)
	owner--
	put(shipped, `{`, 0o644)
	if err := os.Rename(local, local+".off"); err != nil {
		t.Fatal(err)
	}
	want("the shipped one is damaged", Watch, true)
	if err := os.Mkdir(local, 0o755); err != nil {
		t.Fatal(err)
	}
	want("a folder in its place", Watch, true)
}

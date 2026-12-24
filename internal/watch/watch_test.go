package watch

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestFile(t *testing.T) {
	dir := t.TempDir()
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	told := make(chan struct{}, 1)
	if err := File(ctx, dir, "guard.json", told); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "guard.json")
	expect := func(what string, want bool) {
		t.Helper()
		wait := 5 * time.Second
		if !want {
			wait = 4 * settle
		}
		select {
		case <-told:
			if !want {
				t.Errorf("%s was told", what)
			}
		case <-time.After(wait):
			if want {
				t.Errorf("%s was not told", what)
			}
		}
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.WriteFile(path, []byte("{}"), 0o644))
	expect("writing it", true)
	must(os.WriteFile(path+".new", []byte("{}"), 0o644))
	expect("another file", false)
	must(os.Rename(path+".new", path))
	expect("replacing it", true)
	must(os.Chmod(path, 0o666))
	expect("other permissions", true)
	must(os.Remove(path))
	expect("removing it", true)
	if err := File(ctx, filepath.Join(dir, "nothing"), "x", told); err == nil {
		t.Error("a folder that is not there can be watched")
	}
}

func TestMounts(t *testing.T) {
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	told := make(chan struct{}, 1)
	if err := Mounts(ctx, "/proc/self/mountinfo", told); err != nil {
		t.Skip(err)
	}
	if err := Mounts(ctx, filepath.Join(t.TempDir(), "nothing"), told); err == nil {
		t.Error("a list that is not there can be watched")
	}
}

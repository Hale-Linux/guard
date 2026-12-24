package rules

import (
	"strings"
	"testing"
)

func TestList(t *testing.T) {
	seen := map[string]bool{}
	for i, r := range All {
		if int(r.Number) != i+1 {
			t.Errorf("%s has the number %d at place %d", r.ID, r.Number, i+1)
		}
		if seen[r.ID] || r.ID == "" || r.Title.TR == "" || r.Title.EN == "" || r.Reason == "" {
			t.Errorf("%+v is not complete", r)
		}
		seen[r.ID] = true
		if got, ok := ByID(r.ID); !ok || got.Number != r.Number {
			t.Errorf("%s is not found by its name", r.ID)
		}
		if got, ok := ByNumber(r.Number); !ok || got.ID != r.ID {
			t.Errorf("%s is not found by its number", r.ID)
		}
	}
	for _, n := range []uint8{0, uint8(len(All) + 1), 255} {
		if _, ok := ByNumber(n); ok {
			t.Errorf("there is a rule %d", n)
		}
	}
	for _, r := range All {
		if r.Ask != (r.Number == Keys || r.Number == Passwords) {
			t.Errorf("%s: exceptions %v", r.ID, r.Ask)
		}
	}
}

// The kernel part reads 31 bytes of a name and has room for 256 names.
func TestNames(t *testing.T) {
	count, seen := 0, map[string]Tag{}
	for tag, names := range Names {
		if tag < TagEtc || tag > TagHostKey {
			t.Errorf("tag %d", tag)
		}
		for _, name := range names {
			count++
			if len(name) > 31 || name == "" || strings.Contains(name, "/") {
				t.Errorf("%q cannot be compared", name)
			}
			if other, twice := seen[name]; twice {
				t.Errorf("%q means %d and %d", name, other, tag)
			}
			seen[name] = tag
		}
	}
	if count > 256 {
		t.Errorf("%d names", count)
	}
	for tag := TagEtc; tag <= TagHostKey; tag++ {
		if len(Names[tag]) == 0 {
			t.Errorf("no name for the tag %d", tag)
		}
	}
}

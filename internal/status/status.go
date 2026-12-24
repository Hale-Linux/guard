// Package status keeps a file that tells other programs how the guard stands.
package status

import (
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/Hale-Linux/guard/internal/rules"
)

// Status is what the file says. Everything in it may be read by everybody.
type Status struct {
	// Mode is what holds right now: off, watch or enforce.
	Mode string `json:"mode"`
	// Wanted is what the settings say. It differs from Mode when something is wrong.
	Wanted string `json:"wanted"`
	// Problem says why, for people.
	Problem *rules.Text `json:"problem,omitempty"`
	Since   int64       `json:"since"` // ms since 1970
	Rules   []Rule      `json:"rules"`
	Allowed []Allowed   `json:"allowed,omitempty"`
	// Without are the checks this kernel does not take.
	Without []string `json:"without,omitempty"`
}

// Rule is one line of the list and how often it was touched since the start.
type Rule struct {
	ID    string     `json:"id"`
	Title rules.Text `json:"title"`
	// Ask is set where the person may make an exception.
	Ask     bool   `json:"ask"`
	Seen    uint64 `json:"seen"`
	Refused uint64 `json:"refused"`
	Last    int64  `json:"last"` // ms since 1970, 0: never
}

// Allowed is an exception that holds.
type Allowed struct {
	Rule  string `json:"rule"`
	UID   uint32 `json:"uid"`
	Until int64  `json:"until"`
}

// New lists every rule with nothing counted yet.
func New() *Status {
	s := &Status{}
	for _, r := range rules.All {
		s.Rules = append(s.Rules, Rule{ID: r.ID, Title: r.Title, Ask: r.Ask})
	}
	return s
}

// Write replaces the file at once and as a whole.
func (s *Status) Write(path string) error {
	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".guard-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(append(raw, '\n'))
	if err == nil {
		err = f.Chmod(0o644)
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

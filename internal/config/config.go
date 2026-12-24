// Package config reads guard.json: what Hale ships, and on top of it what was
// changed on this computer.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
	"time"

	"github.com/Hale-Linux/guard/internal/rules"
)

// The two modes.
const (
	Watch   = "watch"
	Enforce = "enforce"
)

const (
	maxSize = 64 << 10
	maxLong = 24 * time.Hour // no exception lasts longer
	maxMany = 32
)

// Config is what the file can say.
type Config struct {
	Mode string `json:"mode"`
	// Allow are exceptions the person made. One whose time is over means nothing.
	Allow []Allow `json:"allow,omitempty"`
}

// Allow is an exception from one rule, for one person, for a while.
type Allow struct {
	Rule  string    `json:"rule"`
	UID   uint32    `json:"uid"`
	Until time.Time `json:"until"`
}

// Read reads the shipped file and lays the local one over it. When the local one
// cannot be used, the shipped settings are returned together with the reason. The
// last error is for a shipped file that is no good; there is a default for that too.
func Read(shipped, local string, now time.Time) (c Config, problem error) {
	c = Config{Mode: Watch}
	if err := file(shipped, &c, now); err != nil && !errors.Is(err, os.ErrNotExist) {
		c, problem = Config{Mode: Watch}, fmt.Errorf("%s: %w", shipped, err)
	}
	changed := c
	if err := file(local, &changed, now); err == nil {
		c = changed
	} else if !errors.Is(err, os.ErrNotExist) {
		problem = errors.Join(problem, fmt.Errorf("%s: %w", local, err))
	}
	return c, problem
}

// file lays a file over c. On an error c may be half changed.
func file(name string, c *Config, now time.Time) error {
	f, err := os.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("not a file")
	}
	if s, ok := info.Sys().(*syscall.Stat_t); !ok || s.Uid != owner || info.Mode().Perm()&0o022 != 0 {
		return errors.New("others than root can change it")
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxSize+1))
	if err != nil {
		return err
	}
	if len(raw) > maxSize {
		return errors.New("too large")
	}
	return parse(raw, c, now)
}

// owner is who the files have to belong to. Tests are not root.
var owner uint32

// Parse checks the text of a file.
func Parse(raw []byte, now time.Time) (Config, error) {
	c := Config{Mode: Watch}
	return c, parse(raw, &c, now)
}

func parse(raw []byte, c *Config, now time.Time) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields() // a typing error must not look like a setting
	if err := d.Decode(c); err != nil {
		return err
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return errors.New("something follows the settings")
	}
	return c.check(now)
}

func (c *Config) check(now time.Time) error {
	if c.Mode != Watch && c.Mode != Enforce {
		return fmt.Errorf("mode is %q, not %q or %q", c.Mode, Watch, Enforce)
	}
	if len(c.Allow) > maxMany {
		return fmt.Errorf("more than %d exceptions", maxMany)
	}
	for _, a := range c.Allow {
		r, ok := rules.ByID(a.Rule)
		switch {
		case !ok:
			return fmt.Errorf("there is no rule %q", a.Rule)
		case !r.Ask:
			return fmt.Errorf("there are no exceptions from the rule %q", a.Rule)
		case a.Until.Sub(now) > maxLong:
			return fmt.Errorf("the exception from %q lasts longer than a day", a.Rule)
		}
	}
	return nil
}

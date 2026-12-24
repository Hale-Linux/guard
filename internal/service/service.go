// Package service is the guard as it runs: it loads the kernel part, keeps it in
// line with the settings and writes down what it reports.
//
// Nothing here may ever keep the computer from starting. Whatever goes wrong, the
// guard says so and leaves, and with it goes everything it put into the kernel.
package service

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/cilium/ebpf/ringbuf"

	"github.com/Hale-Linux/guard/internal/book"
	"github.com/Hale-Linux/guard/internal/config"
	"github.com/Hale-Linux/guard/internal/journal"
	"github.com/Hale-Linux/guard/internal/kernel"
	"github.com/Hale-Linux/guard/internal/place"
	"github.com/Hale-Linux/guard/internal/rules"
	"github.com/Hale-Linux/guard/internal/status"
	"github.com/Hale-Linux/guard/internal/watch"
)

// Paths are the files the service works with.
type Paths struct{ Shipped, Local, Status string }

// Patience is how long the start of the computer waits for the guard. After that
// the rest goes on, and the guard comes when it is ready.
const Patience = 8 * time.Second

// off is the mode of a guard that could not start.
const off = "off"

type service struct {
	paths  Paths
	log    *journal.Journal
	guard  *kernel.Guard
	status *status.Status
	config config.Config
	book   *book.Book
	places []kernel.Place
}

// Run works until ctx ends. The error is only for what a second try may mend.
func Run(ctx context.Context, paths Paths, log *journal.Journal) error {
	s := &service{paths: paths, log: log, status: status.New()}
	ready := time.AfterFunc(Patience, func() { _ = journal.Notify("READY=1\nSTATUS=Still loading") })
	defer ready.Stop()
	s.status.Since = time.Now().UnixMilli()
	s.config = s.settings(nil)

	if err := s.load(); err != nil {
		s.off(err)
		return nil
	}
	defer s.guard.Close()
	changed, mounted := make(chan struct{}, 1), make(chan struct{}, 1)
	if err := watch.File(ctx, filepath.Dir(paths.Local), filepath.Base(paths.Local), changed); err != nil {
		log.Write(journal.Error, "Changes of the settings will only be seen after a restart: "+err.Error())
	}
	if err := watch.Mounts(ctx, place.Mounts, mounted); err != nil {
		log.Write(journal.Error, "What is mounted from now on will not be known: "+err.Error())
	}
	s.report()
	ready.Stop()
	_ = journal.Notify("READY=1\nSTATUS=" + s.words())

	events, ended := make(chan kernel.Event), make(chan error, 1)
	go func() {
		var record ringbuf.Record
		for {
			e, err := s.guard.Next(&record)
			if errors.Is(err, ringbuf.ErrClosed) {
				ended <- nil
				return
			} else if err != nil {
				ended <- err
				return
			}
			select {
			case events <- e:
			case <-ctx.Done():
				return
			}
		}
	}()

	tick := time.NewTimer(time.Hour)
	defer tick.Stop()
	tick.Stop()
	report := time.NewTimer(time.Hour)
	defer report.Stop()
	report.Stop()
	for {
		select {
		case e := <-events:
			if s.count(e) {
				report.Reset(2 * time.Second)
			}
			s.book.Add(e)
			s.arm(tick)
		case <-tick.C:
			s.arm(tick)
		case <-report.C:
			s.report()
		case <-changed:
			s.config = s.settings(&s.config)
			s.apply()
			s.report()
			_ = journal.Notify("STATUS=" + s.words())
		case <-mounted:
			s.find()
		case err := <-ended:
			if err != nil {
				return fmt.Errorf("the kernel part cannot be heard any more: %w", err)
			}
			return nil
		case <-ctx.Done():
			_ = journal.Notify("STOPPING=1")
			s.book.Close(kernel.Uptime())
			return nil
		}
	}
}

// arm sets the clock for what the book has to write down later.
func (s *service) arm(t *time.Timer) {
	if next := s.book.Tick(kernel.Uptime()); next > 0 {
		t.Reset(next)
	}
}

// settings reads the files. When they are damaged, what held before goes on, and
// at the start the shipped settings hold.
func (s *service) settings(before *config.Config) config.Config {
	c, problem := config.Read(s.paths.Shipped, s.paths.Local, time.Now())
	if problem == nil {
		return c
	}
	if before != nil {
		c = *before
	}
	s.log.Write(journal.Error, fmt.Sprintf("The settings cannot be used, the mode stays %q: %v", c.Mode, problem))
	return c
}

func (s *service) load() error {
	defer debug.FreeOSMemory() // reading the description of the kernel took room for a moment
	refuse, err := kernel.Active()
	if err != nil {
		s.log.Write(journal.Error, "It is unknown whether this kernel can refuse something, so the guard only watches: "+err.Error())
	} else if !refuse {
		s.log.Write(journal.Error, `The security module "bpf" is not active, so the guard only watches. It has to be in the list lsm= of the kernel command line.`)
	}
	g, err := kernel.Load(refuse)
	if err != nil {
		return err
	}
	s.guard = g
	s.book = book.New(book.Usual, func(l book.Line) {
		s.log.Write(book.Priority(l.Event), book.Sentence(l), book.Fields(l)...)
	}, func(list bool, n int) {
		what := "other things"
		if list {
			what = "things on the list"
		}
		s.log.Write(journal.Notice, fmt.Sprintf("%d %s were too many to be written down one by one.", n, what), journal.Field{Name: "HALE_LOST", Value: fmt.Sprint(n)})
	})
	s.find()
	s.apply()
	if err := g.Start(); err != nil {
		g.Close()
		return err
	}
	for name, err := range g.Without {
		s.log.Write(journal.Error, fmt.Sprintf("This kernel does not take the check %s: %v", name, err))
	}
	s.status.Without = slices.Sorted(maps.Keys(g.Without))
	return nil
}

// find looks where /boot and the EFI partition are.
func (s *service) find() {
	places, err := place.Find()
	if err == nil && !same(places, s.places) {
		if err = s.guard.SetPlaces(places); err == nil {
			s.places = places
		}
	}
	if err != nil {
		s.log.Write(journal.Error, "It is unknown where the files are that start the computer: "+err.Error())
	}
}

func same(a, b []kernel.Place) bool {
	if len(a) != len(b) {
		return false
	}
	for _, p := range a {
		if !slices.Contains(b, p) {
			return false
		}
	}
	return true
}

// apply puts the settings in force.
func (s *service) apply() {
	var leaves []kernel.Leave
	s.status.Allowed = nil
	for _, a := range s.config.Allow {
		r, ok := rules.ByID(a.Rule)
		if !ok || time.Until(a.Until) <= 0 {
			continue
		}
		leaves = append(leaves, kernel.Leave{Rule: r.Number, UID: a.UID, Until: a.Until})
		s.status.Allowed = append(s.status.Allowed, status.Allowed{Rule: a.Rule, UID: a.UID, Until: a.Until.UnixMilli()})
	}
	err := s.guard.SetLeaves(leaves)
	if e := s.guard.Enforce(s.config.Mode == config.Enforce); err == nil {
		err = e
	}
	s.status.Wanted, s.status.Mode, s.status.Problem = s.config.Mode, s.config.Mode, nil
	if err != nil {
		s.log.Write(journal.Error, "The settings could not be put in force: "+err.Error())
		s.status.Mode = config.Watch
		s.status.Problem = &rules.Text{TR: "Ayarlar uygulanamadı, yalnızca izleniyor.", EN: "The settings could not be applied. The guard only watches."}
	} else if !s.guard.CanRefuse && s.config.Mode == config.Enforce {
		s.status.Mode = config.Watch
		s.status.Problem = &rules.Text{TR: "Sistemin çekirdeği engellemeye izin vermiyor, yalnızca izleniyor.", EN: "The kernel of this system does not allow refusing. The guard only watches."}
	}
	s.log.Write(journal.Info, "The guard is there: "+s.words(), journal.Field{Name: "HALE_MODE", Value: s.status.Mode})
}

// words say how the guard stands, for the service manager and the journal.
func (s *service) words() string {
	w := "only watching"
	if s.status.Mode == config.Enforce {
		w = "refusing what is on the list"
	}
	if n := len(s.status.Allowed); n > 0 {
		w += fmt.Sprintf(", with %d exceptions", n)
	}
	if s.status.Mode != s.status.Wanted {
		w += ", although it should refuse"
	}
	return w
}

// off says why there is no guard, to everybody who may want to know.
func (s *service) off(cause error) {
	reason, _, _ := strings.Cut(cause.Error(), "\n")
	s.log.Write(journal.Error, "There is no guard on this computer, nothing is watched: "+reason, journal.Field{Name: "HALE_MODE", Value: off})
	s.status.Mode, s.status.Wanted = off, s.config.Mode
	s.status.Problem = &rules.Text{TR: "Bu bilgisayarda bekçi çalışmıyor, sistemin çekirdeği programını kabul etmedi.",
		EN: "The guard does not run on this computer, the kernel of the system did not accept its program."}
	s.report()
	_ = journal.Notify("READY=1\nSTATUS=Off: " + reason)
}

// count keeps the numbers of the list. It reports whether there is news.
func (s *service) count(e kernel.Event) bool {
	if e.Kind != kernel.List || e.Rule == 0 || int(e.Rule) > len(s.status.Rules) {
		return false
	}
	r := &s.status.Rules[e.Rule-1]
	if e.Verdict == kernel.Refused {
		r.Refused++
	} else {
		r.Seen++
	}
	r.Last = time.Now().UnixMilli()
	return true
}

func (s *service) report() {
	if err := s.status.Write(s.paths.Status); err != nil {
		s.log.Write(journal.Error, "Other programs cannot see how the guard stands: "+err.Error())
	}
}

// Package book turns what the kernel part reports into lines worth reading. The
// same thing done a thousand times is one line, and one more that says how often.
package book

import (
	"net/netip"
	"time"

	"github.com/Hale-Linux/guard/internal/kernel"
)

// Line is something to write down.
type Line struct {
	Event kernel.Event // the first of them
	Count int          // how often it happened
	// Again is set when the first time was written down already.
	Again bool
}

// Limits. Tests make them short.
type Limits struct {
	Quiet time.Duration // how long the same thing is only counted
	Items int           // different things in mind at once
	Lines int           // lines in one minute, for each of the two classes
}

// Usual are the limits of the service.
var Usual = Limits{Quiet: 10 * time.Minute, Items: 512, Lines: 120}

// key is what makes two events the same thing.
type key struct {
	kind            kernel.Kind
	rule            uint8
	act             kernel.Act
	verdict         kernel.Verdict
	uid             uint32
	number          uint32
	program, object string
	address         netip.AddrPort
}

type item struct {
	first kernel.Event
	count int           // since it was last written down
	at    time.Duration // when that was
	told  bool
}

// class separates the list from the rest: a flood of one cannot drown the other.
type class struct {
	minute time.Duration
	lines  int
	missed int
}

// Book is not safe for use by several goroutines.
type Book struct {
	limits  Limits
	write   func(Line)
	missed  func(list bool, count int)
	items   map[key]*item
	order   []key // oldest first
	classes [2]class
}

// New prepares a book. write gets the lines; missed is told how many things in the
// last minute were too many to be written down one by one.
func New(l Limits, write func(Line), missed func(list bool, count int)) *Book {
	return &Book{limits: l, write: write, missed: missed, items: map[key]*item{}}
}

func keyOf(e kernel.Event) key {
	k := key{kind: e.Kind, rule: e.Rule, act: e.Act, verdict: e.Verdict, uid: e.UID, program: e.Program, object: e.Object, address: e.Address}
	if e.Kind != kernel.List { // there it is the number of a process, which says nothing
		k.number = e.Number
	}
	return k
}

// Add takes an event. The clock is that of the events.
func (b *Book) Add(e kernel.Event) {
	k := keyOf(e)
	it := b.items[k]
	if it == nil {
		if len(b.items) >= b.limits.Items {
			b.drop(b.order[0], e.At)
		}
		it = &item{first: e, at: e.At}
		b.items[k] = it
		b.order = append(b.order, k)
	}
	it.count++
	if !it.told && b.allowed(e.Kind == kernel.List, e.At) {
		b.tell(it, e.At)
	}
}

func (b *Book) allowed(list bool, now time.Duration) bool {
	c := b.class(list, now)
	if c.lines >= b.limits.Lines {
		c.missed++
		return false
	}
	c.lines++
	return true
}

func (b *Book) class(list bool, now time.Duration) *class {
	i := 0
	if list {
		i = 1
	}
	c := &b.classes[i]
	if now-c.minute >= time.Minute {
		if c.missed > 0 {
			b.missed(list, c.missed)
		}
		*c = class{minute: now}
	}
	return c
}

func (b *Book) tell(it *item, now time.Duration) {
	b.write(Line{Event: it.first, Count: it.count, Again: it.told})
	it.told, it.count, it.at = true, 0, now
}

// drop forgets a thing; what was only counted so far is written down first.
func (b *Book) drop(k key, now time.Duration) {
	it := b.items[k]
	if it.count > 0 && b.allowed(k.kind == kernel.List, now) {
		b.tell(it, now)
	}
	delete(b.items, k)
	for i := range b.order {
		if b.order[i] == k {
			b.order = append(b.order[:i], b.order[i+1:]...)
			break
		}
	}
}

// Tick writes down what has been counted long enough. It returns how long nothing
// more has to be done; 0 means until the next event.
func (b *Book) Tick(now time.Duration) time.Duration {
	for _, list := range []bool{false, true} {
		b.class(list, now)
	}
	next := time.Duration(0)
	for _, k := range append([]key(nil), b.order...) {
		it := b.items[k]
		left := it.at + b.limits.Quiet - now
		if left <= 0 {
			if it.count > 0 {
				// It goes on: say so and keep counting.
				if b.allowed(k.kind == kernel.List, now) {
					b.tell(it, now)
				}
				it.at, left = now, b.limits.Quiet
			} else {
				b.drop(k, now)
				continue
			}
		}
		if next == 0 || left < next {
			next = left
		}
	}
	for _, c := range b.classes {
		if left := c.minute + time.Minute - now; c.missed > 0 && (next == 0 || left < next) {
			next = max(left, time.Second)
		}
	}
	return next
}

// Close writes down everything that was only counted so far.
func (b *Book) Close(now time.Duration) {
	for len(b.order) > 0 {
		b.drop(b.order[0], now)
	}
	for i := range b.classes {
		if n := b.classes[i].missed; n > 0 {
			b.missed(i == 1, n)
		}
	}
}

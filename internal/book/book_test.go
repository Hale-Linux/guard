package book

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Hale-Linux/guard/internal/journal"
	"github.com/Hale-Linux/guard/internal/kernel"
	"github.com/Hale-Linux/guard/internal/rules"
)

type notes struct {
	lines  []Line
	missed map[bool]int
}

func newBook(l Limits) (*Book, *notes) {
	n := &notes{missed: map[bool]int{}}
	return New(l, func(l Line) { n.lines = append(n.lines, l) }, func(list bool, c int) { n.missed[list] += c }), n
}

func open(path string, at time.Duration) kernel.Event {
	return kernel.Event{Kind: kernel.List, Rule: rules.Keys, Act: kernel.ActRead, Program: "/usr/bin/cat", Object: path, At: at, PID: uint32(at)}
}

func TestSameThing(t *testing.T) {
	b, n := newBook(Limits{Quiet: time.Minute, Items: 10, Lines: 10})
	for i := range 1000 {
		b.Add(open("/home/x/.ssh/id", time.Duration(i)*time.Millisecond))
	}
	if len(n.lines) != 1 || n.lines[0].Count != 1 {
		t.Fatalf("%d lines for the same thing: %+v", len(n.lines), n.lines)
	}
	left := b.Tick(30 * time.Second)
	if left != 30*time.Second || len(n.lines) != 1 {
		t.Fatalf("%v left, %d lines", left, len(n.lines))
	}
	b.Tick(time.Minute)
	if len(n.lines) != 2 || n.lines[1].Count != 999 || !n.lines[1].Again {
		t.Fatalf("the rest was not told: %+v", n.lines)
	}
	if left := b.Tick(3 * time.Minute); left != 0 || len(b.items) != 0 {
		t.Fatalf("nothing happened any more, but %d things are kept for %v", len(b.items), left)
	}
	if len(n.lines) != 2 {
		t.Fatalf("a line about nothing: %+v", n.lines[2:])
	}
}

func TestMany(t *testing.T) {
	b, n := newBook(Limits{Quiet: time.Minute, Items: 50, Lines: 20})
	for i := range 5000 {
		b.Add(open(fmt.Sprint("/home/x/.ssh/", i), time.Duration(i)*time.Millisecond))
	}
	if len(n.lines) != 20 {
		t.Fatalf("%d lines in one minute", len(n.lines))
	}
	if len(b.items) > 50 || len(b.order) != len(b.items) {
		t.Fatalf("%d things and %d in order", len(b.items), len(b.order))
	}
	// The flood does not silence the other class.
	b.Add(kernel.Event{Kind: kernel.Connect, At: 5 * time.Second})
	if len(n.lines) != 21 {
		t.Fatal("another kind of line was held back")
	}
	b.Close(6 * time.Second)
	if n.missed[true] == 0 || n.missed[false] != 0 {
		t.Fatalf("missed: %v", n.missed)
	}
}

func TestTickAlwaysMovesOn(t *testing.T) {
	b, _ := newBook(Limits{Quiet: time.Minute, Items: 50, Lines: 3})
	for i := range 40 {
		b.Add(open(fmt.Sprint(i%20), time.Duration(i)*time.Second))
	}
	now := 40 * time.Second
	for range 1000 {
		left := b.Tick(now)
		if left == 0 {
			return
		}
		if left < 0 || left > time.Minute {
			t.Fatalf("%v left", left)
		}
		now += left
	}
	t.Fatal("it never comes to rest")
}

func TestWords(t *testing.T) {
	for _, c := range []struct {
		e    kernel.Event
		want string
		prio int
	}{
		{open("/home/x/.ssh/id", 0), "Not refused, only watched: /usr/bin/cat of the assistant wanted to read /home/x/.ssh/id (a private key).", journal.Notice},
		{kernel.Event{Kind: kernel.List, Rule: rules.BPF, Verdict: kernel.Refused, Act: kernel.ActCall, Comm: "x"}, "Refused: x of the assistant wanted to use programs inside the kernel.", journal.Warning},
		{kernel.Event{Kind: kernel.List, Rule: rules.Root, Verdict: kernel.Refused, Act: kernel.ActBecome, Program: "/tmp/x"}, "Refused: /tmp/x of the assistant wanted to use rights that nobody gave it.", journal.Critical},
		{kernel.Event{Kind: kernel.List, Rule: rules.Programs, Verdict: kernel.Refused, Act: kernel.ActStop, Program: "/usr/bin/kill", Object: "/usr/libexec/hale/haled"},
			"Refused: /usr/bin/kill of the assistant wanted to stop or signal /usr/libexec/hale/haled (not a program of its own).", journal.Warning},
		{kernel.Event{Kind: kernel.Start, Program: "/usr/bin/ls", Object: "/usr/bin/ls"}, "The assistant started /usr/bin/ls.", journal.Info},
		{kernel.Event{Kind: kernel.Start, Program: "./x.sh", Object: "/usr/bin/bash"}, "The assistant started ./x.sh (/usr/bin/bash).", journal.Info},
		{kernel.Event{Kind: kernel.Connect, Program: "/usr/bin/curl", Number: 6, Address: netip.MustParseAddrPort("[2001:db8::1]:443")}, "/usr/bin/curl of the assistant connected to [2001:db8::1]:443 (tcp).", journal.Info},
	} {
		if got := Sentence(Line{Event: c.e, Count: 1}); got != c.want {
			t.Errorf("got  %s\nwant %s", got, c.want)
		}
		if got := Priority(c.e); got != c.prio {
			t.Errorf("%s: priority %d", c.want, got)
		}
	}
	if got := Sentence(Line{Event: open("/k", 0), Count: 7, Again: true}); !strings.HasSuffix(got, ", 7 more times.") {
		t.Error(got)
	}
	// Every rule and every deed has words of its own.
	for _, r := range rules.All {
		for a := kernel.ActRead; a <= kernel.ActStop; a <<= 1 {
			s := Sentence(Line{Event: kernel.Event{Kind: kernel.List, Rule: r.Number, Act: a}, Count: 1})
			if strings.Contains(s, "touch") || strings.Contains(s, "unknown") || strings.Contains(s, "  ") {
				t.Errorf("%s, %d: %s", r.ID, a, s)
			}
		}
	}
}

func TestFields(t *testing.T) {
	names := map[string]string{}
	for _, f := range Fields(Line{Event: kernel.Event{Kind: kernel.Connect, Number: 17, UID: 1000, Address: netip.MustParseAddrPort("192.0.2.1:53")}, Count: 3}) {
		names[f.Name] = f.Value
	}
	for name, want := range map[string]string{"HALE_GUARD": "connect", "HALE_RESULT": "seen", "HALE_ADDRESS": "192.0.2.1", "HALE_PORT": "53", "HALE_PROTOCOL": "udp", "HALE_COUNT": "3", "HALE_UID": "1000", "HALE_RULE": ""} {
		if names[name] != want {
			t.Errorf("%s is %q, not %q", name, names[name], want)
		}
	}
}

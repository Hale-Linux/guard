package book

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/Hale-Linux/guard/internal/journal"
	"github.com/Hale-Linux/guard/internal/kernel"
	"github.com/Hale-Linux/guard/internal/rules"
)

// Words for what was done to something: tried, and the name for the journal's field.
var deeds = []struct {
	act   kernel.Act
	tried string
	name  string
}{
	{kernel.ActRead | kernel.ActWrite, "open", "read+write"},
	{kernel.ActRead, "read", "read"},
	{kernel.ActWrite, "change", "write"},
	{kernel.ActCreate, "create", "create"},
	{kernel.ActRemove, "remove", "remove"},
	{kernel.ActMove, "move, link or replace", "move"},
	{kernel.ActMode, "change the permissions of", "mode"},
	{kernel.ActConnect, "connect to", "connect"},
	{kernel.ActMount, "mount", "mount"},
	{kernel.ActLoad, "load", "load"},
	{kernel.ActAttach, "reach into", "attach"},
	{kernel.ActCall, "use", "call"},
	{kernel.ActBecome, "gain", "become"},
	{kernel.ActStop, "stop or signal", "stop"},
}

func deed(a kernel.Act) (tried, name string) {
	for _, d := range deeds {
		if a == d.act {
			return d.tried, d.name
		}
	}
	return "touch", "other"
}

var protocols = map[uint32]string{0: "", 1: "icmp", 6: "tcp", 17: "udp", 33: "dccp", 58: "icmp6", 132: "sctp", 262: "mptcp"}

func protocol(n uint32) string {
	if name, ok := protocols[n]; ok {
		return name
	}
	return strconv.Itoa(int(n))
}

// verdicts are the values of HALE_RESULT.
func verdict(e kernel.Event) string {
	switch {
	case e.Verdict == kernel.Refused:
		return "refused"
	case e.Verdict == kernel.Excepted:
		return "excepted"
	case e.Kind == kernel.List:
		return "watched"
	}
	return "seen"
}

func who(e kernel.Event) string {
	if e.Program != "" {
		return e.Program
	}
	if e.Comm != "" {
		return e.Comm
	}
	return "a program"
}

// Sentence says in English what happened, for the journal.
func Sentence(l Line) string {
	e := l.Event
	var s string
	switch e.Kind {
	case kernel.Start:
		s = "The assistant started " + e.Object
		if e.Program != "" && e.Program != e.Object {
			s = fmt.Sprintf("The assistant started %s (%s)", e.Program, e.Object)
		}
	case kernel.Change:
		tried, _ := deed(e.Act)
		s = fmt.Sprintf("%s of the assistant wanted to %s %s, which does not belong to the person", who(e), tried, e.Object)
	case kernel.Connect:
		s = fmt.Sprintf("%s of the assistant connected to %s", who(e), e.Address)
		if p := protocol(e.Number); p != "" {
			s += " (" + p + ")"
		}
	case kernel.Rights:
		s = fmt.Sprintf("%s of the assistant started %s, which gives more rights", who(e), e.Object)
		switch {
		case e.Verdict == kernel.Refused:
			s += "; it was refused"
		case e.Number == 0:
			s += "; it gained nothing"
		}
	case kernel.Driver:
		s = fmt.Sprintf("%s of the assistant made the kernel look for the driver %s", who(e), e.Object)
	case kernel.List:
		s = listed(e)
	default:
		s = "Something unknown happened"
	}
	if l.Again {
		s += fmt.Sprintf(", %d more times", l.Count)
	} else if l.Count > 1 {
		s += fmt.Sprintf(", %d times", l.Count)
	}
	return s + "."
}

func listed(e kernel.Event) string {
	r, ok := rules.ByNumber(e.Rule)
	if !ok {
		return "Something unknown on the list was touched"
	}
	tried, _ := deed(e.Act)
	what := e.Object
	switch {
	case e.Rule == rules.Root:
		what, tried = "rights that nobody gave it", "use"
	case e.Rule == rules.Kernel, e.Rule == rules.BPF:
		what = r.Reason
	case what == "":
		what = r.Reason
	default:
		what += " (" + r.Reason + ")"
	}
	switch e.Verdict {
	case kernel.Refused:
		return fmt.Sprintf("Refused: %s of the assistant wanted to %s %s", who(e), tried, what)
	case kernel.Excepted:
		return fmt.Sprintf("Allowed for now: %s of the assistant wanted to %s %s", who(e), tried, what)
	}
	return fmt.Sprintf("Not refused, only watched: %s of the assistant wanted to %s %s", who(e), tried, what)
}

// Priority is how important a line is.
func Priority(e kernel.Event) int {
	switch {
	case e.Rule == rules.Root:
		return journal.Critical
	case e.Verdict == kernel.Refused:
		return journal.Warning
	case e.Kind == kernel.List, e.Kind == kernel.Rights:
		return journal.Notice
	}
	return journal.Info
}

// Fields are the parts of a line, for programs.
func Fields(l Line) []journal.Field {
	e := l.Event
	f := []journal.Field{
		{Name: "HALE_GUARD", Value: e.Kind.String()},
		{Name: "HALE_RESULT", Value: verdict(e)},
		{Name: "HALE_PROGRAM", Value: e.Program},
		{Name: "HALE_COMM", Value: e.Comm},
		{Name: "HALE_PID", Value: strconv.Itoa(int(e.PID))},
		{Name: "HALE_UID", Value: strconv.Itoa(int(e.UID))},
		{Name: "HALE_COUNT", Value: strconv.Itoa(l.Count)},
		{Name: "HALE_OBJECT", Value: strings.TrimSpace(e.Object)},
	}
	if r, ok := rules.ByNumber(e.Rule); ok {
		f = append(f, journal.Field{Name: "HALE_RULE", Value: r.ID})
	}
	if e.Act != 0 {
		_, name := deed(e.Act)
		f = append(f, journal.Field{Name: "HALE_ACT", Value: name})
	}
	if e.Address.IsValid() {
		f = append(f, journal.Field{Name: "HALE_ADDRESS", Value: e.Address.Addr().String()},
			journal.Field{Name: "HALE_PORT", Value: strconv.Itoa(int(e.Address.Port()))},
			journal.Field{Name: "HALE_PROTOCOL", Value: protocol(e.Number)})
	}
	return f
}

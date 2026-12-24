package kernel

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"time"
)

// Kind is what happened.
type Kind uint8

// The numbers are those of enum kind in bpf/guard.h.
const (
	Start Kind = iota + 1
	Change
	Connect
	Rights
	Driver
	List
	kinds
)

func (k Kind) String() string {
	return [...]string{"", "start", "change", "connect", "rights", "driver", "list"}[min(k, kinds)%kinds]
}

// Act is what was done, one bit each.
type Act uint32

// The numbers are those of enum act in bpf/guard.h.
const (
	ActRead Act = 1 << iota
	ActWrite
	ActCreate
	ActRemove
	ActMove
	ActMode
	ActConnect
	ActMount
	ActLoad
	ActAttach
	ActCall
	ActBecome
	ActStop
)

// Verdict is what came of it.
type Verdict uint8

// The numbers are those of enum verdict in bpf/guard.h.
const (
	Seen Verdict = iota
	Refused
	Excepted
)

// Event is one thing that the assistant did or tried.
type Event struct {
	At      time.Duration // since the computer started
	PID     uint32
	UID     uint32 // of the person the assistant works for
	Kind    Kind
	Rule    uint8 // 0: nothing on the list
	Act     Act
	Verdict Verdict
	Comm    string // the name of the thread
	Program string // the file it runs; for Start what was asked for, such as a script
	Object  string // a path, or another word for what it was about
	Number  uint32 // see bpf/guard.h
	Address netip.AddrPort
}

const (
	programSize = 256
	objectSize  = 512
	eventSize   = 1024
)

var errShort = errors.New("an event is cut off")

// decode reads struct event of bpf/guard.h.
func decode(raw []byte) (Event, error) {
	if len(raw) < eventSize {
		return Event{}, errShort
	}
	le := binary.LittleEndian
	head := raw[programSize+objectSize:]
	e := Event{
		At:     time.Duration(le.Uint64(head)),
		PID:    le.Uint32(head[8:]),
		UID:    le.Uint32(head[12:]),
		Act:    Act(le.Uint32(head[16:])),
		Number: le.Uint32(head[20:]),
		Kind:   Kind(head[28]), Rule: head[29], Verdict: Verdict(head[30]),
		Comm:    text(head[52:68]),
		Program: text(from(raw[:programSize], le.Uint16(head[24:]))),
		Object:  text(from(raw[programSize:programSize+objectSize], le.Uint16(head[26:]))),
	}
	switch port := le.Uint16(head[32:]); head[31] {
	case 2:
		e.Address = netip.AddrPortFrom(netip.AddrFrom4([4]byte(head[36:40])), port)
	case 10:
		e.Address = netip.AddrPortFrom(netip.AddrFrom16([16]byte(head[36:52])).Unmap(), port)
	}
	return e, nil
}

func from(field []byte, at uint16) []byte {
	return field[min(int(at), len(field)):]
}

// text ends at the first zero. Names in Linux may hold anything but a zero and a
// slash: what is no readable text does not go further.
func text(raw []byte) string {
	if i := bytes.IndexByte(raw, 0); i >= 0 {
		raw = raw[:i]
	}
	return string(bytes.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return '\uFFFD'
		}
		return r
	}, bytes.ToValidUTF8(raw, []byte("\uFFFD"))))
}

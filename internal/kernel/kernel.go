// Package kernel loads the programs of the guard and talks to them. Everything it
// puts into the kernel goes when the process ends, however it ends.
package kernel

import (
	"bytes"
	"cmp"
	_ "embed" // the compiled programs, made by the Makefile
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"

	"github.com/Hale-Linux/guard/internal/rules"
)

//go:embed guard.bpf.o
var object []byte

// Where the kernel lists its active security modules, and describes its types.
const (
	modules = "/sys/kernel/security/lsm"
	types   = "/sys/kernel/btf/vmlinux"
)

// Guard is the part in the kernel.
type Guard struct {
	// CanRefuse is false on a kernel that does not ask programs for permission:
	// then the guard only watches.
	CanRefuse bool
	// Without lists the checks that this kernel does not take, with the reason.
	Without map[string]error

	maps   map[string]*ebpf.Map
	loaded map[string]*ebpf.Program
	links  []link.Link
	reader *ringbuf.Reader
}

// Place is a folder that is known by its number.
type Place struct {
	Inode      uint64
	Device     uint32 // of the file system, as the kernel counts: major<<20 | minor
	_          uint32
	Rule       uint32
	Generation uint32 // 0: does not matter
}

// Leave is an exception for a while.
type Leave struct {
	Rule  uint8
	UID   uint32
	Until time.Time
}

// Active tells whether the kernel asks programs of this kind for permission.
func Active() (bool, error) {
	list, err := os.ReadFile(modules)
	if err != nil {
		return false, fmt.Errorf("the list of active security modules cannot be read: %w", err)
	}
	return slices.Contains(strings.Split(strings.TrimSpace(string(list)), ","), "bpf"), nil
}

// Load brings the programs into the kernel, without starting them.
func Load(refuse bool) (*Guard, error) {
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(object))
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(types); err != nil {
		return nil, fmt.Errorf("this kernel does not describe itself (CONFIG_DEBUG_INFO_BTF): %w", err)
	}
	g := &Guard{CanRefuse: refuse, Without: map[string]error{}, maps: map[string]*ebpf.Map{}}
	other := "guard_"
	if refuse {
		other = "watch_"
	}
	for name := range spec.Programs {
		if strings.HasPrefix(name, other) {
			delete(spec.Programs, name)
		}
	}
	if err := g.load(spec); err != nil {
		g.Close()
		return nil, err
	}
	return g, nil
}

func (g *Guard) load(spec *ebpf.CollectionSpec) error {
	for name, m := range spec.Maps {
		made, err := ebpf.NewMap(m)
		if err != nil {
			return fmt.Errorf("make the map %s: %w", name, err)
		}
		g.maps[name] = made
	}
	var err error
	if g.reader, err = ringbuf.NewReader(g.maps["events"]); err != nil {
		return err
	}
	for tag, names := range rules.Names {
		for _, name := range names {
			key := [32]byte{}
			copy(key[:31], name)
			if err := g.maps["names"].Put(key, uint32(tag)); err != nil {
				return fmt.Errorf("teach the kernel the name %s: %w", name, err)
			}
		}
	}
	programs, err := g.programs(spec, spec.Programs)
	if err != nil {
		// One at a time: a kernel that does not know one of the hooks still gets the others.
		programs = map[string]*ebpf.Program{}
		for name, p := range spec.Programs {
			one, err := g.programs(spec, map[string]*ebpf.ProgramSpec{name: p})
			if err != nil {
				g.miss(name, err)
				continue
			}
			programs[name] = one[name]
		}
	}
	g.loaded = programs
	return nil
}

// programs loads some of the programs, which use the maps that are there already.
func (g *Guard) programs(spec *ebpf.CollectionSpec, some map[string]*ebpf.ProgramSpec) (map[string]*ebpf.Program, error) {
	c, err := ebpf.NewCollectionWithOptions(&ebpf.CollectionSpec{Maps: spec.Maps, Programs: some, Types: spec.Types, ByteOrder: spec.ByteOrder},
		ebpf.CollectionOptions{MapReplacements: g.maps})
	if err != nil {
		return nil, err
	}
	defer c.Close()
	out := map[string]*ebpf.Program{}
	for name := range some {
		out[name] = c.DetachProgram(name)
	}
	return out, nil
}

func (g *Guard) miss(name string, err error) {
	g.Without[strings.TrimPrefix(strings.TrimPrefix(name, "guard_"), "watch_")] = err
}

// Start attaches the programs: first those that know who the assistant is, then
// those that look at what it does, last a look at what is running already.
func (g *Guard) Start() error {
	names := make([]string, 0, len(g.loaded))
	for name := range g.loaded {
		names = append(names, name)
	}
	slices.SortFunc(names, func(a, b string) int { return cmp.Or(rank(a)-rank(b), strings.Compare(a, b)) })
	for _, name := range names {
		p := g.loaded[name]
		if err := g.attach(p); err != nil {
			g.miss(name, err)
		}
		p.Close() // the link keeps it
	}
	g.loaded = nil
	if len(g.links) == 0 {
		return errors.New("this kernel takes none of the programs")
	}
	return nil
}

func rank(name string) int {
	switch name {
	case "guard_task_alloc", "watch_task_alloc", "started_in_group", "moved_to_group", "program_started":
		return 0
	case "already_there":
		return 2
	}
	return 1
}

func (g *Guard) attach(p *ebpf.Program) error {
	var l link.Link
	var err error
	switch {
	case p.Type() == ebpf.LSM:
		l, err = link.AttachLSM(link.LSMOptions{Program: p})
	case p == g.loaded["already_there"]:
		return runOnce(p)
	default:
		l, err = link.AttachTracing(link.TracingOptions{Program: p})
	}
	if err == nil {
		g.links = append(g.links, l)
	}
	return err
}

// runOnce lets the program look at every task there is.
func runOnce(p *ebpf.Program) error {
	it, err := link.AttachIter(link.IterOptions{Program: p})
	if err != nil {
		return err
	}
	defer it.Close()
	r, err := it.Open()
	if err != nil {
		return err
	}
	defer r.Close()
	_, err = io.Copy(io.Discard, r)
	return err
}

// Enforce switches between refusing and only writing down.
func (g *Guard) Enforce(on bool) error {
	value := uint32(0)
	if on && g.CanRefuse {
		value = 1
	}
	return g.maps["settings"].Put(uint32(0), value)
}

// SetPlaces replaces the folders that are known by their number.
func (g *Guard) SetPlaces(places []Place) error {
	type key struct {
		Inode  uint64
		Device uint32
		_      uint32
	}
	type value struct{ Rule, Generation uint32 }
	want := map[key]value{}
	for _, p := range places {
		want[key{Inode: p.Inode, Device: p.Device}] = value{p.Rule, p.Generation}
	}
	return replace(g.maps["trees"], want)
}

// SetLeaves replaces the exceptions.
func (g *Guard) SetLeaves(leaves []Leave) error {
	want := map[[2]uint32]uint64{}
	for _, l := range leaves {
		if left := time.Until(l.Until); left > 0 {
			want[[2]uint32{uint32(l.Rule), l.UID}] = uint64(Uptime() + left)
		}
	}
	return replace(g.maps["leaves"], want)
}

// replace makes a map hold what is wanted and nothing else.
func replace[K comparable, V any](m *ebpf.Map, want map[K]V) error {
	var key K
	var value V
	var gone []K
	for it := m.Iterate(); it.Next(&key, &value); {
		if _, ok := want[key]; !ok {
			gone = append(gone, key)
		}
	}
	for k, v := range want {
		if err := m.Put(k, v); err != nil {
			return err
		}
	}
	for _, k := range gone {
		if err := m.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return err
		}
	}
	return nil
}

// Uptime is the clock of the events: time since the start, asleep or not.
func Uptime() time.Duration {
	var t unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &t); err != nil {
		return 0
	}
	return time.Duration(t.Nano())
}

// Next waits for the next event. It ends with os.ErrDeadlineExceeded at the time
// that was set with Deadline, and with ringbuf.ErrClosed after Close.
func (g *Guard) Next(record *ringbuf.Record) (Event, error) {
	if err := g.reader.ReadInto(record); err != nil {
		return Event{}, err
	}
	return decode(record.RawSample)
}

// Deadline says how long Next waits.
func (g *Guard) Deadline(t time.Time) { g.reader.SetDeadline(t) }

// Lost tells how many events were not passed on since the start because there were
// too many: by kind, and by rule for what is on the list.
func (g *Guard) Lost() (byKind map[Kind]uint64, byRule map[uint8]uint64) {
	byKind, byRule = map[Kind]uint64{}, map[uint8]uint64{}
	var slot uint32
	var n uint64
	for it := g.maps["lost"].Iterate(); it.Next(&slot, &n); {
		switch {
		case n == 0:
		case slot >= uint32(kinds):
			byRule[uint8(slot-uint32(kinds))] = n
		default:
			byKind[Kind(slot)] = n
		}
	}
	return byKind, byRule
}

// Close takes everything out of the kernel.
func (g *Guard) Close() {
	for _, l := range slices.Backward(g.links) {
		l.Close()
	}
	g.links = nil
	for _, p := range g.loaded {
		p.Close()
	}
	if g.reader != nil {
		g.reader.Close()
	}
	for _, m := range g.maps {
		m.Close()
	}
}

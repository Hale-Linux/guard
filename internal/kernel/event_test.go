package kernel

import (
	"bytes"
	"encoding/binary"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"

	"github.com/Hale-Linux/guard/internal/rules"
)

// at says where a field lies, from the description that is in the compiled programs.
func at(t *testing.T, of *btf.Struct, name string) (offset, size uint32) {
	t.Helper()
	for _, m := range of.Members {
		if m.Name == name {
			n, err := btf.Sizeof(m.Type)
			if err != nil {
				t.Fatal(err)
			}
			return m.Offset.Bytes(), uint32(n)
		}
	}
	t.Fatalf("struct event has no field %s", name)
	return 0, 0
}

func compiled(t *testing.T) *ebpf.CollectionSpec {
	t.Helper()
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(object))
	if err != nil {
		t.Fatal(err)
	}
	return spec
}

func layout(t *testing.T) *btf.Struct {
	t.Helper()
	var e *btf.Struct
	if err := compiled(t).Types.TypeByName("event", &e); err != nil {
		t.Fatal(err)
	}
	return e
}

// raw is an event as the kernel part writes it.
type raw struct {
	t    *testing.T
	of   *btf.Struct
	data []byte
}

func (r raw) put(name string, value uint64) {
	offset, size := at(r.t, r.of, name)
	b := make([]byte, 8)
	binary.LittleEndian.PutUint64(b, value)
	copy(r.data[offset:offset+size], b)
}

func (r raw) bytes(name string, value []byte) {
	offset, size := at(r.t, r.of, name)
	copy(r.data[offset:offset+size], value)
}

// path is written from the end of its field to the beginning.
func (r raw) path(name, value string) {
	offset, size := at(r.t, r.of, name)
	begin := size - uint32(len(value))
	copy(r.data[offset+begin:offset+size], value)
	r.put(name+"_at", uint64(begin))
}

func TestDecode(t *testing.T) {
	of := layout(t)
	if of.Size != eventSize {
		t.Fatalf("an event has %d bytes", of.Size)
	}
	r := raw{t, of, make([]byte, of.Size)}
	r.put("time", 5_000_000_000)
	r.put("pid", 4242)
	r.put("uid", 1000)
	r.put("act", uint64(ActRead|ActWrite))
	r.put("number", 6)
	r.put("kind", uint64(List))
	r.put("rule", uint64(rules.Keys))
	r.put("verdict", uint64(Refused))
	r.bytes("comm", []byte("cat\x00rest"))
	r.path("program", "/usr/bin/cat")
	r.path("object", "/home/x/.ssh/id_ed25519")
	r.put("family", 10)
	r.put("port", 443)
	r.bytes("address", []byte{0x20, 1, 0xd, 0xb8, 15: 1})
	e, err := decode(r.data)
	if err != nil {
		t.Fatal(err)
	}
	if e.At != 5*time.Second || e.PID != 4242 || e.UID != 1000 || e.Act != ActRead|ActWrite || e.Number != 6 ||
		e.Kind != List || e.Rule != rules.Keys || e.Verdict != Refused || e.Comm != "cat" ||
		e.Program != "/usr/bin/cat" || e.Object != "/home/x/.ssh/id_ed25519" || e.Address.String() != "[2001:db8::1]:443" {
		t.Errorf("%+v", e)
	}

	r.put("family", 2)
	r.bytes("address", []byte{192, 0, 2, 1})
	if e, _ = decode(r.data); e.Address.String() != "192.0.2.1:443" {
		t.Error(e.Address)
	}
	// A path that fills its field, and places outside of it.
	long := "/" + strings.Repeat("y", objectSize-1)
	r.path("object", long)
	if e, _ = decode(r.data); e.Object != long {
		t.Error(e.Object)
	}
	r.put("object_at", 65535)
	r.put("program_at", objectSize)
	if e, _ = decode(r.data); e.Object != "" || e.Program != "" {
		t.Errorf("%q %q", e.Object, e.Program)
	}
	if _, err := decode(r.data[:eventSize-1]); err == nil {
		t.Error("half an event was taken")
	}
}

func TestText(t *testing.T) {
	for in, want := range map[string]string{
		"/a b/ş\x00x":            "/a b/ş",
		"/a\nMESSAGE=evil":       "/a\uFFFDMESSAGE=evil",
		"/\xff\xfe":              "/\uFFFD",
		"/\x1b[31mred\x7f\u009b": "/\uFFFD[31mred\uFFFD\uFFFD",
		"":                       "",
	} {
		if got := text([]byte(in)); got != want {
			t.Errorf("%q became %q, not %q", in, got, want)
		}
	}
}

// constants reads an enum of guard.h.
func constants(t *testing.T, name string) map[string]uint64 {
	t.Helper()
	var e *btf.Enum
	source, err := os.ReadFile("bpf/guard.h")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]uint64{}
	if err := compiled(t).Types.TypeByName(name, &e); err == nil {
		for _, v := range e.Values {
			out[v.Name] = v.Value
		}
		return out
	}
	// The compiler leaves out what no program mentions by its type.
	body := regexp.MustCompile(`(?s)enum ` + name + ` \{(.*?)\};`).FindSubmatch(source)
	if body == nil {
		t.Fatalf("there is no enum %s", name)
	}
	plain := regexp.MustCompile(`(?s)/\*.*?\*/`).ReplaceAll(body[1], nil)
	next := uint64(0)
	for _, item := range strings.Split(string(plain), ",") {
		id, value, set := strings.Cut(strings.TrimSpace(item), "=")
		if id = strings.TrimSpace(id); id == "" {
			continue
		}
		switch value = strings.TrimSpace(value); {
		case !set:
		case strings.HasPrefix(value, "1 << "):
			next = 1 << (value[5:][0] - '0')
			if len(value) > 6 {
				next = 1 << (10*(value[5]-'0') + value[6] - '0')
			}
		default:
			next = uint64(value[0] - '0')
		}
		out[id] = next
		next++
	}
	return out
}

func TestSameNumbers(t *testing.T) {
	for enum, want := range map[string]map[string]uint64{
		"kind": {"KIND_START": uint64(Start), "KIND_CHANGE": uint64(Change), "KIND_CONNECT": uint64(Connect), "KIND_RIGHTS": uint64(Rights),
			"KIND_DRIVER": uint64(Driver), "KIND_LIST": uint64(List), "KINDS": uint64(kinds)},
		"act": {"ACT_READ": uint64(ActRead), "ACT_WRITE": uint64(ActWrite), "ACT_CREATE": uint64(ActCreate), "ACT_REMOVE": uint64(ActRemove),
			"ACT_MOVE": uint64(ActMove), "ACT_MODE": uint64(ActMode), "ACT_CONNECT": uint64(ActConnect), "ACT_MOUNT": uint64(ActMount),
			"ACT_LOAD": uint64(ActLoad), "ACT_ATTACH": uint64(ActAttach), "ACT_CALL": uint64(ActCall), "ACT_BECOME": uint64(ActBecome), "ACT_STOP": uint64(ActStop)},
		"verdict": {"SEEN": uint64(Seen), "REFUSED": uint64(Refused), "EXCEPTED": uint64(Excepted)},
		"rule": {"RULE_NONE": 0, "RULE_DISKS": uint64(rules.Disks), "RULE_BOOT": uint64(rules.Boot), "RULE_ACCOUNTS": uint64(rules.Accounts),
			"RULE_HALE": uint64(rules.Hale), "RULE_KEYS": uint64(rules.Keys), "RULE_PASSWORDS": uint64(rules.Passwords), "RULE_KERNEL": uint64(rules.Kernel),
			"RULE_PROGRAMS": uint64(rules.Programs), "RULE_KEYBOARD": uint64(rules.Keyboard), "RULE_BPF": uint64(rules.BPF), "RULE_ROOT": uint64(rules.Root),
			"RULES": uint64(len(rules.All) + 1)},
		"tag": {"TAG_ETC": uint64(rules.TagEtc), "TAG_VAR": uint64(rules.TagVar), "TAG_LIB": uint64(rules.TagLib), "TAG_HALE": uint64(rules.TagHale),
			"TAG_ACCOUNT": uint64(rules.TagAccount), "TAG_APPROVE": uint64(rules.TagApprove), "TAG_SSH": uint64(rules.TagSSH), "TAG_PUBLIC": uint64(rules.TagPublic),
			"TAG_BROWSER": uint64(rules.TagBrowser), "TAG_SECRET": uint64(rules.TagSecret), "TAG_WALLET": uint64(rules.TagWallet), "TAG_BSG": uint64(rules.TagBSG),
			"TAG_TRUST": uint64(rules.TagTrust), "TAG_HOSTKEY": uint64(rules.TagHostKey)},
	} {
		got := constants(t, enum)
		if len(got) != len(want) {
			t.Errorf("enum %s: %v", enum, got)
		}
		for name, value := range want {
			if n, ok := got[name]; !ok || n != value {
				t.Errorf("%s is %d in the kernel part and %d here", name, n, value)
			}
		}
	}
}

// Both halves of every check are there, and whatever is attached is known to Start.
func TestPrograms(t *testing.T) {
	spec := compiled(t)
	for name, p := range spec.Programs {
		hook, guard := strings.CutPrefix(name, "guard_")
		if guard {
			other := spec.Programs["watch_"+hook]
			if other == nil || p.Type != ebpf.LSM || p.AttachTo != hook || other.Type != ebpf.Tracing || other.AttachTo != "security_"+hook {
				t.Errorf("%s: %v on %s, and %+v", name, p.Type, p.AttachTo, other)
			}
		}
		if p.License != "GPL" {
			t.Errorf("%s: license %q", name, p.License)
		}
	}
	for _, name := range []string{"guard_task_alloc", "watch_task_alloc", "started_in_group", "moved_to_group", "program_started", "already_there"} {
		if spec.Programs[name] == nil {
			t.Errorf("there is no program %s", name)
		}
	}
	if m := spec.Maps["names"]; m.KeySize != 32 {
		t.Errorf("names have %d bytes", m.KeySize)
	}
}

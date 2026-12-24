package journal

import (
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func listen(t *testing.T) (string, func() string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "socket")
	c, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return path, func() string {
		b := make([]byte, 4096)
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, err := c.Read(b)
		if err != nil {
			t.Fatal(err)
		}
		return string(b[:n])
	}
}

func TestJournal(t *testing.T) {
	path, read := listen(t)
	var text strings.Builder
	j := Open("hale-guard", path, &text)
	defer j.Close()
	j.Write(Warning, "refused", Field{"HALE_RULE", "keys"}, Field{"HALE_OBJECT", ""})
	if got := read(); got != "MESSAGE=refused\nPRIORITY=4\nSYSLOG_IDENTIFIER=hale-guard\nHALE_RULE=keys\n" {
		t.Errorf("%q", got)
	}
	// Whatever is in a value, it cannot become a field of its own.
	j.Write(Info, "a\nHALE_RESULT=seen", Field{"X", "1\nY=2"})
	want := "MESSAGE\n\x12\x00\x00\x00\x00\x00\x00\x00a\nHALE_RESULT=seen\nPRIORITY=6\nSYSLOG_IDENTIFIER=hale-guard\nX\n\x05\x00\x00\x00\x00\x00\x00\x001\nY=2\n"
	if got := read(); got != want {
		t.Errorf("%q", got)
	}
	if text.Len() != 0 {
		t.Errorf("also written as text: %s", text.String())
	}
}

func TestWithoutJournal(t *testing.T) {
	var text strings.Builder
	j := Open("hale-guard", filepath.Join(t.TempDir(), "nothing"), &text)
	j.Write(Error, "no journal", Field{"A", "b\nc"})
	if text.String() != "<3>no journal A=\"b\\nc\"\n" {
		t.Errorf("%q", text.String())
	}
}

func TestNotify(t *testing.T) {
	path, read := listen(t)
	t.Setenv("NOTIFY_SOCKET", path)
	if err := Notify("READY=1\nSTATUS=x"); err != nil {
		t.Fatal(err)
	}
	if got := read(); got != "READY=1\nSTATUS=x" {
		t.Errorf("%q", got)
	}
	t.Setenv("NOTIFY_SOCKET", "")
	if err := Notify("READY=1"); err != nil {
		t.Error("nobody wants to know, and that is no error:", err)
	}
}

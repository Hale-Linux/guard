// Package journal writes lines with fields to the journal of the system.
package journal

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"
)

// Socket is where the journal listens.
const Socket = "/run/systemd/journal/socket"

// Priorities of syslog.
const (
	Critical = 2
	Error    = 3
	Warning  = 4
	Notice   = 5
	Info     = 6
)

// Field is one named value. Names are capital letters, digits and underscores.
type Field struct{ Name, Value string }

// Journal is a connection to the journal, or to a plain text where there is none.
type Journal struct {
	name string
	conn *net.UnixConn
	text io.Writer
}

// Open connects to the journal at path. Without one, lines go to text.
func Open(name, path string, text io.Writer) *Journal {
	j := &Journal{name: name, text: text}
	if c, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: path, Net: "unixgram"}); err == nil {
		j.conn = c
	}
	return j
}

// Write sends one line. A journal that does not take it at once must not hold up
// whoever watches: then the line goes to the text.
func (j *Journal) Write(priority int, message string, fields ...Field) {
	if j.conn != nil {
		var b bytes.Buffer
		add(&b, "MESSAGE", message)
		add(&b, "PRIORITY", fmt.Sprint(priority))
		add(&b, "SYSLOG_IDENTIFIER", j.name)
		for _, f := range fields {
			if f.Value != "" {
				add(&b, f.Name, f.Value)
			}
		}
		_ = j.conn.SetWriteDeadline(time.Now().Add(time.Second))
		if _, err := j.conn.Write(b.Bytes()); err == nil {
			return
		}
	}
	var s strings.Builder
	fmt.Fprintf(&s, "<%d>%s", priority, message)
	for _, f := range fields {
		if f.Value != "" {
			fmt.Fprintf(&s, " %s=%q", f.Name, f.Value)
		}
	}
	fmt.Fprintln(j.text, s.String())
}

// add appends a field in the format of systemd-journald.
func add(b *bytes.Buffer, name, value string) {
	b.WriteString(name)
	if strings.Contains(value, "\n") {
		b.WriteByte('\n')
		_ = binary.Write(b, binary.LittleEndian, uint64(len(value)))
	} else {
		b.WriteByte('=')
	}
	b.WriteString(value)
	b.WriteByte('\n')
}

// Close closes the connection.
func (j *Journal) Close() {
	if j.conn != nil {
		j.conn.Close()
	}
}

// Notify tells the service manager something, if there is one that wants to know.
func Notify(state string) error {
	path := os.Getenv("NOTIFY_SOCKET")
	if path == "" {
		return nil
	}
	if path[0] == '@' {
		path = "\x00" + path[1:]
	}
	c, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		return err
	}
	defer c.Close()
	_, err = c.Write([]byte(state))
	return err
}

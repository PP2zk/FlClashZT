package ztbridge

import (
	"encoding/binary"
	"hash/crc32"
	"os"
	"path/filepath"
	"time"
)

type udpPorts struct{ v4, v6 uint16 }

func portFile(home string) string {
	return filepath.Join(home, "embedded-zerotier", "udp-ports")
}

// These are local socket preferences, independent of per-peer path hints.
func loadPorts(home string) udpPorts {
	data, err := os.ReadFile(portFile(home))
	if err != nil || len(data) != 12 || string(data[:4]) != "ZTP1" ||
		binary.BigEndian.Uint32(data[8:]) != crc32.ChecksumIEEE(data[:8]) {
		return udpPorts{}
	}
	return udpPorts{binary.BigEndian.Uint16(data[4:]), binary.BigEndian.Uint16(data[6:])}
}

func (p udpPorts) save(home string) error {
	name := portFile(home)
	f, err := os.CreateTemp(filepath.Dir(name), ".udp-ports-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	data := []byte("ZTP1")
	data = binary.BigEndian.AppendUint16(data, p.v4)
	data = binary.BigEndian.AppendUint16(data, p.v6)
	data = binary.BigEndian.AppendUint32(data, crc32.ChecksumIEEE(data))
	_, err = f.Write(data)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), name)
}

// A peer can reply to HELLO but still prefer an old port for a heartbeat
// plus 5 seconds. Revalidate once after that window, even after a reply.
type portRecheck struct {
	pending bool
	due     time.Time
}

func (r *portRecheck) registered(now time.Time) {
	if r.pending && r.due.IsZero() {
		r.due = now.Add(22 * time.Second)
	}
}

func (r *portRecheck) ready(now time.Time) bool {
	if r.due.IsZero() || now.Before(r.due) {
		return false
	}
	*r = portRecheck{}
	return true
}

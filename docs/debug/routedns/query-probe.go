// query.go — minimal raw-DNS UDP probe: prints the A record of NAME@SERVER.
//go:build ignore

package main

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"time"
)

func main() {
	server, name := os.Args[1], os.Args[2]

	var q [255]byte
	binary.BigEndian.PutUint16(q[0:], 0x1234) // ID
	binary.BigEndian.PutUint16(q[2:], 0x0100) // flags: RD
	binary.BigEndian.PutUint16(q[4:], 1)      // QDCOUNT
	off := 12
	for _, label := range split(name) {
		q[off] = byte(len(label))
		copy(q[off+1:], label)
		off += 1 + len(label)
	}
	q[off] = 0
	off++
	binary.BigEndian.PutUint16(q[off:], 1) // QTYPE A
	off += 2
	binary.BigEndian.PutUint16(q[off:], 1) // QCLASS IN
	off += 2

	c, err := net.DialTimeout("udp", server, 2*time.Second)
	if err != nil {
		fmt.Println("DIAL FAIL:", err)
		os.Exit(1)
	}
	defer c.Close()
	if _, err := c.Write(q[:off]); err != nil {
		fmt.Println("SEND FAIL:", err)
		os.Exit(1)
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 512)
	n, err := c.Read(buf)
	if err != nil {
		fmt.Println("READ FAIL:", err)
		os.Exit(1)
	}
	if n < 12 {
		fmt.Println("SHORT RESPONSE")
		os.Exit(1)
	}
	rcode := binary.BigEndian.Uint16(buf[3:]) & 0x0f
	ancount := binary.BigEndian.Uint16(buf[6:])
	fmt.Printf("rcode=%d ancount=%d", rcode, ancount)
	p := 12
	for {
		if p >= n {
			break
		}
		l := int(buf[p])
		if l == 0 {
			p += 5
			break
		}
		p += 1 + l
	}
	for i := 0; i < int(ancount) && p+12 <= n; i++ {
		if buf[p]&0xC0 == 0xC0 {
			p += 2
		} else {
			for p < n && buf[p] != 0 {
				p += 1 + int(buf[p])
			}
			p++
		}
		typ := binary.BigEndian.Uint16(buf[p:])
		p += 8
		rdlen := int(binary.BigEndian.Uint16(buf[p:]))
		p += 2
		if typ == 1 && rdlen == 4 {
			fmt.Printf(" A=%d.%d.%d.%d", buf[p], buf[p+1], buf[p+2], buf[p+3])
		} else {
			fmt.Printf(" type=%d rdlen=%d data=%s", typ, rdlen, hex.EncodeToString(buf[p:p+rdlen]))
		}
		p += rdlen
	}
	fmt.Println()
}

func split(name string) []string {
	var out []string
	cur := ""
	for _, r := range name {
		if r == '.' {
			if cur != "" {
				out = append(out, cur)
			}
			cur = ""
			continue
		}
		cur += string(r)
	}
	if cur != "" {
		out = append(out, cur)
	}
	return out
}

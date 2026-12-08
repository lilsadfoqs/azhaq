package portscan

import (
	"encoding/binary"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// The services of the RPC family. Each request is the first message of its
// protocol and is sent to the service's usual ports only. None calls a
// program the dump lists, mounts or lists a share, or names an account: the
// portmapper's DUMP lists what is registered, an RPC NULL call (procedure 0,
// a ping that does nothing) says a program is served, and a DCE/RPC bind to
// the endpoint mapper says what the interface answers. mountd sits on a port
// the portmapper hands out, so it is named from the dump alone
// (nameFromRPCBind) and is sent nothing: its NULL call would add its usual
// ports to every default scan.
func init() {
	register(
		// rpcbind over TCP: the DUMP of UDP's reader (udp_proto2.go) behind a
		// record mark (RFC 5531, 11).
		&protocol{name: "rpcbind", ports: []int{111},
			request: func(target) []byte { return rpcCall(100000, 2, 4) }, frame: rpcFrame, read: rpcbindRead},
		// NFS: the NULL procedure of program 100003, version 3.
		&protocol{name: "nfs", ports: []int{2049},
			request: func(target) []byte { return rpcCall(100003, 3, 0) }, frame: rpcFrame,
			read: rpcNullRead(100003, "nfs")},
		// MSRPC: a DCE/RPC bind to the endpoint mapper ([C706] 12.6.4.3),
		// read for its bind_ack. No request follows the bind.
		&protocol{name: "msrpc", ports: []int{135},
			request: func(target) []byte { return dceBind() }, frame: dceFrame, read: dceRead},
	)
}

// rpcXid is the transaction id of every TCP call, so a reader knows the reply
// is the answer to ours.
const rpcXid = 0x617a6871

// rpcCall is a call of procedure proc of program prog, version vers, with
// AUTH_NONE and no arguments (RFC 5531, 9), in one record (RFC 5531, 11).
func rpcCall(prog, vers, proc uint32) []byte {
	b := binary.BigEndian.AppendUint32(nil, 0x80000000|40)
	for _, v := range []uint32{rpcXid, 0, 2, prog, vers, proc, 0, 0, 0, 0} {
		b = binary.BigEndian.AppendUint32(b, v) // xid, CALL, rpc version, program, version, procedure, two AUTH_NONE
	}
	return b
}

// rpcFrame says how long the record stream of a reply is: a word with the
// length of each fragment and a last-fragment bit.
func rpcFrame(b []byte) int {
	pos := 0
	for {
		if len(b)-pos < 4 {
			return 0
		}
		h := binary.BigEndian.Uint32(b[pos:])
		n := int(h &^ 0x80000000)
		if n < 4 || n > 1<<16 {
			return -1
		}
		pos += 4 + n
		if h&0x80000000 != 0 {
			return pos
		}
		if pos > len(b) {
			return pos
		}
	}
}

// rpcReply takes the fragments of a reply to our call and returns what follows
// an accepted reply's status: the status of the call and the rest. Another
// transaction, a call, a refused reply or trailing bytes are not ours.
func rpcReply(r []byte) (stat uint32, rest []byte, ok bool) {
	var m []byte
	for {
		if len(r) < 4 {
			return 0, nil, false
		}
		h := binary.BigEndian.Uint32(r)
		n := int(h &^ 0x80000000)
		if n > len(r)-4 || n > 1<<16 {
			return 0, nil, false
		}
		m = append(m, r[4:4+n]...)
		r = r[4+n:]
		if h&0x80000000 != 0 {
			break
		}
	}
	if len(r) != 0 || len(m) < 24 || binary.BigEndian.Uint32(m) != rpcXid ||
		binary.BigEndian.Uint32(m[4:]) != 1 || binary.BigEndian.Uint32(m[8:]) != 0 {
		return 0, nil, false
	}
	vl := int(binary.BigEndian.Uint32(m[16:])) // the verifier's body, padded to four bytes
	if vl > 400 || len(m) < 20+(vl+3)&^3+4 {
		return 0, nil, false
	}
	off := 20 + (vl+3)&^3
	return binary.BigEndian.Uint32(m[off:]), m[off+4:], true
}

// rpcListing is what a portmapper's dump says, kept on the port that gave it so
// that the ports it lists can be named (nameFromRPCBind).
type rpcListing struct{ entries []rpcEntry }

// rpcbindRead reads a DUMP reply: the programs registered, as the portmapper
// lists them, with their versions and ports. Nothing listed is called.
func rpcbindRead(r []byte, o *Open) bool {
	stat, body, ok := rpcReply(r)
	if !ok || stat != 0 {
		return false
	}
	es := rpcEntries(body)
	o.Service, o.Banner, o.rpc = "rpcbind", "rpcbind", &rpcListing{es}
	if len(es) == 0 {
		return true
	}
	type prog struct {
		vers     []uint32
		tcp, udp []uint32
		name     string
		number   uint32
	}
	var order []uint32
	by := map[uint32]*prog{}
	for _, e := range es {
		p := by[e.prog]
		if p == nil {
			p = &prog{name: rpcName(e.prog), number: e.prog}
			by[e.prog] = p
			order = append(order, e.prog)
		}
		if !slices.Contains(p.vers, e.vers) {
			p.vers = append(p.vers, e.vers)
		}
		switch e.proto {
		case 6:
			if !slices.Contains(p.tcp, e.port) {
				p.tcp = append(p.tcp, e.port)
			}
		case 17:
			if !slices.Contains(p.udp, e.port) {
				p.udp = append(p.udp, e.port)
			}
		}
	}
	var names, list []string
	seen := map[string]bool{}
	for _, n := range order {
		p := by[n]
		if !seen[p.name] {
			seen[p.name] = true
			names = append(names, p.name)
		}
		slices.Sort(p.vers)
		var vs []string
		for _, v := range p.vers {
			vs = append(vs, strconv.Itoa(int(v)))
		}
		s := fmt.Sprintf("%s (%d) v%s", p.name, p.number, strings.Join(vs, ","))
		if len(p.tcp) > 0 {
			s += " tcp " + joinPorts(p.tcp)
		}
		if len(p.udp) > 0 {
			s += " udp " + joinPorts(p.udp)
		}
		list = append(list, s)
	}
	o.Banner = "rpcbind: " + strings.Join(names[:min(len(names), 8)], ", ")
	const show = 12
	o.Extra = strings.Join(list[:min(len(list), show)], "; ")
	if len(list) > show {
		o.Extra += fmt.Sprintf("; and %d more", len(list)-show)
	}
	return true
}

func joinPorts(p []uint32) string {
	slices.Sort(p)
	var s []string
	for _, v := range p {
		s = append(s, strconv.Itoa(int(v)))
	}
	return strings.Join(s, ",")
}

// rpcNullRead reads the answer to a NULL call of program prog: a success, or
// the PROG_MISMATCH of a server that has the program in other versions only
// (RFC 5531, 9). Both say the program is served; PROG_UNAVAIL and a refused
// call do not.
func rpcNullRead(prog uint32, name string) func([]byte, *Open) bool {
	return func(r []byte, o *Open) bool {
		stat, rest, ok := rpcReply(r)
		if !ok {
			return false
		}
		switch {
		case stat == 0 && len(rest) == 0:
			o.Extra = "rpc program " + strconv.Itoa(int(prog)) + " answers a null call"
		case stat == 2 && len(rest) == 8:
			lo, hi := binary.BigEndian.Uint32(rest), binary.BigEndian.Uint32(rest[4:])
			if lo > hi || hi > 16 {
				return false
			}
			o.Extra = fmt.Sprintf("rpc program %d, version %d to %d", prog, lo, hi)
			if lo == hi {
				o.Extra = fmt.Sprintf("rpc program %d, version %d", prog, lo)
			}
		default:
			return false
		}
		o.Service, o.Banner = name, "rpc null call answered"
		return true
	}
}

// nameFromRPCBind names the open ports an rpcbind of the same address lists
// for NFS or mountd (over TCP), when nothing else named them: the host's
// portmapper says what is registered, and nothing is sent. A port that said
// anything of its own, or that a protocol named, is left as it is.
func nameFromRPCBind(open []Open) {
	var l *rpcListing
	for i := range open {
		if open[i].rpc != nil {
			l = open[i].rpc
			break
		}
	}
	if l == nil {
		return
	}
	for i := range open {
		o := &open[i]
		if o.rpc != nil || o.Banner != "" || o.Service != "" && !strings.HasSuffix(o.Service, "?") {
			continue
		}
		for _, prog := range []uint32{100005, 100003} {
			var vers []string
			for _, e := range l.entries {
				if e.proto == 6 && int(e.port) == o.Port && e.prog == prog {
					vers = append(vers, strconv.Itoa(int(e.vers)))
				}
			}
			if len(vers) > 0 {
				o.Service = rpcPrograms[prog]
				o.Banner = "registered with rpcbind, version " + strings.Join(vers, ",")
				break
			}
		}
	}
}

// dceBind is a bind PDU for the endpoint mapper's interface
// (e1af8308-5d1f-11c9-91a4-08002b14a0fa, version 3.0) with the NDR transfer
// syntax (8a885d04-1ceb-11c9-9fe8-08002b104860, version 2.0), no
// authentication ([C706] 12.6.3.3 and 12.6.4.3). Its call id is 1.
func dceBind() []byte {
	b := []byte{5, 0, 11, 0x03, 0x10, 0, 0, 0, 72, 0, 0, 0, 1, 0, 0, 0}
	b = append(b, 0xd0, 0x10, 0xd0, 0x10, 0, 0, 0, 0, 1, 0, 0, 0) // fragment sizes, assoc group, one context
	b = append(b, 0, 0, 1, 0)                                     // context 0, one transfer syntax
	b = append(b, 0x08, 0x83, 0xaf, 0xe1, 0x1f, 0x5d, 0xc9, 0x11, 0x91, 0xa4, 0x08, 0x00, 0x2b, 0x14, 0xa0, 0xfa, 3, 0, 0, 0)
	b = append(b, 0x04, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11, 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60, 2, 0, 0, 0)
	return b
}

// dceFrame says how long a connection-oriented PDU is: its fragment length,
// at byte 8, once its version, type and byte order agree with a bind's
// answer.
func dceFrame(b []byte) int {
	if len(b) >= 1 && b[0] != 5 || len(b) >= 3 && b[2] != 12 && b[2] != 13 || len(b) >= 5 && b[4]&0xf0 != 0x10 {
		return -1
	}
	if len(b) < 10 {
		return 0
	}
	n := int(binary.LittleEndian.Uint16(b[8:]))
	if n < 20 || n > 4096 {
		return -1
	}
	return n
}

// dceRead takes the bind_ack to our bind (or the bind_nak of a server that
// refuses it): version 5, our call id and a fragment length that is the PDU's.
func dceRead(r []byte, o *Open) bool {
	if len(r) < 20 || dceFrame(r) != len(r) || r[1] > 1 || binary.LittleEndian.Uint32(r[12:]) != 1 || binary.LittleEndian.Uint16(r[10:]) != 0 {
		return false
	}
	if r[2] == 13 { // bind_nak: a reason, then the versions it supports
		o.Extra = "bind_nak, reason " + strconv.Itoa(int(binary.LittleEndian.Uint16(r[16:])))
		o.Service, o.Banner = "msrpc", "dce/rpc bind_nak"
		return true
	}
	// bind_ack: fragment sizes, association group, the secondary address, then
	// the result of each context, padded to a multiple of four.
	if len(r) < 26 {
		return false
	}
	sl := int(binary.LittleEndian.Uint16(r[24:]))
	off := (26 + sl + 3) &^ 3
	if len(r) < off+4+24 || r[off] != 1 {
		return false
	}
	res := binary.LittleEndian.Uint16(r[off+4:])
	o.Extra = fmt.Sprintf("association group %d", binary.LittleEndian.Uint32(r[20:]))
	if sec := strings.TrimRight(string(r[26:26+sl]), "\x00"); sec != "" && isText([]byte(sec)) {
		o.Extra += ", secondary address " + strconv.Quote(sec)
	}
	o.Banner = "dce/rpc bind_ack: endpoint mapper accepted"
	if res != 0 {
		o.Banner = fmt.Sprintf("dce/rpc bind_ack: endpoint mapper refused (reason %d)", binary.LittleEndian.Uint16(r[off+6:]))
	}
	o.Service = "msrpc"
	return true
}

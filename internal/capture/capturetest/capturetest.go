// Package capturetest builds synthetic pcap/pcapng captures of device->server TCP traffic for tests.
package capturetest

import (
	"bytes"
	"net"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

// Defaults: addresses shaped like the UCI -> UDM link-local inform traffic (not real hosts).
var (
	DefaultSrcIP  = net.ParseIP("fe80::200:5eff:fe00:5301")
	DefaultDstIP  = net.ParseIP("fe80::5ad6:1fff:fe62:3db9")
	DefaultDstMAC = net.HardwareAddr{0x58, 0xd6, 0x1f, 0x62, 0x3d, 0xb9}
)

// File accumulates the device->server half of TCP connections, as the BPF filter sees them.
type File struct {
	t      testing.TB
	lt     layers.LinkType
	frames [][]byte
	times  []time.Time
	ts     time.Time
	Port   uint16 // Destination port, default 8080.
}

// New returns an empty capture with Ethernet or Linux SLL framing.
func New(t testing.TB, lt layers.LinkType) *File {
	return &File{t: t, lt: lt, ts: time.Unix(1_700_000_000, 0), Port: 8080}
}

func (p *File) segment(src net.HardwareAddr, sport uint16, seq uint32, syn, fin bool, payload []byte) {
	p.t.Helper()
	ip := &layers.IPv6{Version: 6, HopLimit: 64, SrcIP: DefaultSrcIP, DstIP: DefaultDstIP, NextHeader: layers.IPProtocolTCP}
	tcp := &layers.TCP{SrcPort: layers.TCPPort(sport), DstPort: layers.TCPPort(p.Port), Seq: seq, ACK: !syn, Ack: 1, SYN: syn, FIN: fin, PSH: len(payload) > 0, Window: 2048}
	if err := tcp.SetNetworkLayerForChecksum(ip); err != nil {
		p.t.Fatal(err)
	}
	var link gopacket.SerializableLayer
	switch p.lt {
	case layers.LinkTypeEthernet:
		link = &layers.Ethernet{SrcMAC: src, DstMAC: DefaultDstMAC, EthernetType: layers.EthernetTypeIPv6}
	case layers.LinkTypeLinuxSLL:
		link = linuxSLL{src}
	default:
		p.t.Fatalf("capturetest: unsupported link type %s", p.lt)
	}
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, link, ip, tcp, gopacket.Payload(payload)); err != nil {
		p.t.Fatal(err)
	}
	p.ts = p.ts.Add(time.Millisecond)
	p.frames = append(p.frames, bytes.Clone(buf.Bytes()))
	p.times = append(p.times, p.ts)
}

// linuxSLL serializes a Linux cooked header (gopacket cannot serialize LinuxSLL itself).
type linuxSLL struct{ src net.HardwareAddr }

func (l linuxSLL) LayerType() gopacket.LayerType { return layers.LayerTypeLinuxSLL }
func (l linuxSLL) SerializeTo(b gopacket.SerializeBuffer, _ gopacket.SerializeOptions) error {
	h, err := b.PrependBytes(16)
	if err != nil {
		return err
	}
	clear(h)
	h[3] = 1 // ARPHRD_ETHER; packet type 0 = to us.
	h[5] = 6 // Address length.
	copy(h[6:12], l.src)
	h[14], h[15] = 0x86, 0xdd
	return nil
}

const isn = 1000

// Conn appends a connection from src carrying stream in mss-sized segments. syn/fin include the
// handshake segments. order permutes (or repeats) the data segments; nil keeps them in order.
func (p *File) Conn(src net.HardwareAddr, sport uint16, stream []byte, syn, fin bool, mss int, order []int) {
	if syn {
		p.segment(src, sport, isn, true, false, nil)
	}
	type seg struct {
		seq  uint32
		data []byte
	}
	var segs []seg
	for off := 0; off < len(stream); off += mss {
		end := min(off+mss, len(stream))
		segs = append(segs, seg{uint32(isn + 1 + off), stream[off:end]})
	}
	if order == nil {
		for i := range segs {
			order = append(order, i)
		}
	}
	for _, i := range order {
		p.segment(src, sport, segs[i].seq, false, false, segs[i].data)
	}
	if fin {
		p.segment(src, sport, uint32(isn+1+len(stream)), false, true, nil)
	}
	p.ts = p.ts.Add(48 * time.Second) // Next inform.
}

// Pcap returns the capture in pcap format.
func (p *File) Pcap() []byte {
	p.t.Helper()
	var out bytes.Buffer
	w := pcapgo.NewWriter(&out)
	if err := w.WriteFileHeader(65536, p.lt); err != nil {
		p.t.Fatal(err)
	}
	for i, f := range p.frames {
		if err := w.WritePacket(gopacket.CaptureInfo{Timestamp: p.times[i], CaptureLength: len(f), Length: len(f)}, f); err != nil {
			p.t.Fatal(err)
		}
	}
	return out.Bytes()
}

// Pcapng returns the capture in pcapng format.
func (p *File) Pcapng() []byte {
	p.t.Helper()
	var out bytes.Buffer
	w, err := pcapgo.NewNgWriter(&out, p.lt)
	if err != nil {
		p.t.Fatal(err)
	}
	for i, f := range p.frames {
		if err := w.WritePacket(gopacket.CaptureInfo{Timestamp: p.times[i], CaptureLength: len(f), Length: len(f)}, f); err != nil {
			p.t.Fatal(err)
		}
	}
	if err := w.Flush(); err != nil {
		p.t.Fatal(err)
	}
	return out.Bytes()
}

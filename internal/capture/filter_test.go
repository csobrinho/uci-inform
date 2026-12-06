package capture

import (
	"net"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"golang.org/x/net/bpf"
)

var (
	testDev    = net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, 0x01}
	testGw     = net.HardwareAddr{0x58, 0xd6, 0x1f, 0x62, 0x3d, 0xb9}
	testOther  = net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, 0x02} // Same high bytes, different low.
	testOther2 = net.HardwareAddr{0x02, 0x00, 0x5e, 0x00, 0x53, 0x01} // Same low bytes, different high.
	devIP6     = net.ParseIP("fe80::200:5eff:fe00:5301")
	gwIP6      = net.ParseIP("fe80::5ad6:1fff:fe62:3db9")
	devIP4     = net.ParseIP("192.0.2.20").To4()
	gwIP4      = net.ParseIP("192.0.2.1").To4()
)

type frame struct {
	src, dst     net.HardwareAddr
	v6, udp      bool
	ipOptions    bool
	sport, dport uint16
	fragOffset   uint16
	payload      []byte
}

func (f frame) bytes(t *testing.T) []byte {
	t.Helper()
	eth := &layers.Ethernet{SrcMAC: f.src, DstMAC: f.dst}
	var l []gopacket.SerializableLayer
	var nl gopacket.NetworkLayer
	if f.v6 {
		eth.EthernetType = layers.EthernetTypeIPv6
		ip := &layers.IPv6{Version: 6, HopLimit: 64, SrcIP: devIP6, DstIP: gwIP6, NextHeader: layers.IPProtocolTCP}
		if f.udp {
			ip.NextHeader = layers.IPProtocolUDP
		}
		l, nl = append(l, eth, ip), ip
	} else {
		eth.EthernetType = layers.EthernetTypeIPv4
		ip := &layers.IPv4{Version: 4, TTL: 64, SrcIP: devIP4, DstIP: gwIP4, Protocol: layers.IPProtocolTCP, FragOffset: f.fragOffset}
		if f.udp {
			ip.Protocol = layers.IPProtocolUDP
		}
		if f.ipOptions {
			// 8 bytes of options (NOP padding + EOL) shift the TCP header to offset 14+28.
			ip.Options = []layers.IPv4Option{{OptionType: 1}, {OptionType: 1}, {OptionType: 1}, {OptionType: 1},
				{OptionType: 1}, {OptionType: 1}, {OptionType: 1}, {OptionType: 0}}
		}
		l, nl = append(l, eth, ip), ip
	}
	if f.udp {
		u := &layers.UDP{SrcPort: layers.UDPPort(f.sport), DstPort: layers.UDPPort(f.dport)}
		if err := u.SetNetworkLayerForChecksum(nl); err != nil {
			t.Fatal(err)
		}
		l = append(l, u)
	} else {
		tcp := &layers.TCP{SrcPort: layers.TCPPort(f.sport), DstPort: layers.TCPPort(f.dport), Seq: 1, Window: 1024, PSH: true, ACK: true}
		if err := tcp.SetNetworkLayerForChecksum(nl); err != nil {
			t.Fatal(err)
		}
		l = append(l, tcp)
	}
	l = append(l, gopacket.Payload(f.payload))
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, l...); err != nil {
		t.Fatalf("serialize: %v", err)
	}
	return buf.Bytes()
}

func TestFilter(t *testing.T) {
	raw, err := Filter(testDev, 8080)
	if err != nil {
		t.Fatal(err)
	}
	prog, ok := bpf.Disassemble(raw)
	if !ok {
		t.Fatal("disassemble failed")
	}
	vm, err := bpf.NewVM(prog)
	if err != nil {
		t.Fatal(err)
	}

	body := []byte("POST /inform HTTP/1.1\r\n\r\nTNBU")
	tests := []struct {
		name   string
		f      frame
		accept bool
	}{
		{"ipv6 inform request", frame{src: testDev, dst: testGw, v6: true, sport: 45264, dport: 8080, payload: body}, true},
		{"ipv6 bare ack", frame{src: testDev, dst: testGw, v6: true, sport: 45264, dport: 8080}, true},
		{"ipv4 inform request", frame{src: testDev, dst: testGw, sport: 45264, dport: 8080, payload: body}, true},
		{"ipv4 with options", frame{src: testDev, dst: testGw, ipOptions: true, sport: 45264, dport: 8080, payload: body}, true},
		{"ipv6 server reply", frame{src: testGw, dst: testDev, v6: true, sport: 8080, dport: 45264, payload: body}, false},
		{"ipv6 device src port 8080", frame{src: testDev, dst: testGw, v6: true, sport: 8080, dport: 443}, false},
		{"ipv6 other device", frame{src: testOther, dst: testGw, v6: true, sport: 45264, dport: 8080, payload: body}, false},
		{"ipv6 other device high bytes", frame{src: testOther2, dst: testGw, v6: true, sport: 45264, dport: 8080, payload: body}, false},
		{"ipv6 other port", frame{src: testDev, dst: testGw, v6: true, sport: 45264, dport: 8443, payload: body}, false},
		{"ipv6 udp 8080", frame{src: testDev, dst: testGw, v6: true, udp: true, sport: 45264, dport: 8080, payload: body}, false},
		{"ipv4 udp 8080", frame{src: testDev, dst: testGw, udp: true, sport: 45264, dport: 8080, payload: body}, false},
		{"ipv4 non-first fragment", frame{src: testDev, dst: testGw, fragOffset: 100, sport: 45264, dport: 8080, payload: body}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			data := tc.f.bytes(t)
			n, err := vm.Run(data)
			if err != nil {
				t.Fatalf("vm: %v", err)
			}
			if got := n > 0; got != tc.accept {
				t.Errorf("kernel filter accept = %v, want %v (ret %d)", got, tc.accept, n)
			}
			// The userspace check used for capture files must agree with the kernel filter.
			if _, _, got := match(data, layers.LinkTypeEthernet, testDev, 8080); got != tc.accept {
				t.Errorf("match() = %v, want %v", got, tc.accept)
			}
		})
	}

	// Non-IP and truncated frames are rejected (out-of-bounds loads return 0).
	arp := make([]byte, 42)
	copy(arp[6:], testDev)
	arp[12], arp[13] = 0x08, 0x06
	if n, _ := vm.Run(arp); n != 0 {
		t.Errorf("arp accepted")
	}
	if n, _ := vm.Run(testDev); n != 0 {
		t.Errorf("truncated frame accepted")
	}
}

func TestFilterBadMAC(t *testing.T) {
	if _, err := Filter(net.HardwareAddr{1, 2, 3}, 8080); err == nil {
		t.Error("expected error for short MAC")
	}
}

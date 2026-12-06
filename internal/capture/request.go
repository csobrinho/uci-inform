package capture

import (
	"bufio"
	"bytes"
	"io"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/tcpassembly"
)

const (
	informPath = "/inform"

	// MaxBody caps an inform request body. UCI informs are ~4 KiB.
	MaxBody = 1 << 20
	// maxHeader caps the HTTP request headers.
	maxHeader = 16 << 10
)

// Inform is one captured POST /inform request.
type Inform struct {
	Body []byte    // The raw inform packet (HTTP request body).
	Src  string    // Source address:port.
	Dst  string    // Destination address:port.
	Time time.Time // Timestamp of the last segment of the request.
}

// requests is the tcpassembly.StreamFactory. Streams buffer their bytes and parse them synchronously,
// in the goroutine that feeds the assembler: no goroutine is started per stream.
type requests struct {
	mac     net.HardwareAddr // Expected MAC in the inform header.
	result  *Inform          // First complete inform request, nil until found.
	streams int              // TCP streams seen.
}

func (f *requests) New(netFlow, tcpFlow gopacket.Flow) tcpassembly.Stream {
	src, dst := netFlow.Endpoints()
	sp, dp := tcpFlow.Endpoints()
	s := &requestStream{
		f:   f,
		src: net.JoinHostPort(src.String(), sp.String()),
		dst: net.JoinHostPort(dst.String(), dp.String()),
	}
	f.streams++
	slog.Debug("capture: new TCP stream", "src", s.src, "dst", s.dst)
	return s
}

// requestStream accumulates one direction of a TCP connection and extracts the first HTTP request.
type requestStream struct {
	f        *requests
	src, dst string
	buf      []byte
	done     bool // Request extracted, or the stream is unusable.
}

func (s *requestStream) Reassembled(rs []tcpassembly.Reassembly) {
	if s.done || s.f.result != nil {
		return
	}
	for _, r := range rs {
		if r.Skip != 0 {
			// A gap (lost segments) or a connection whose start we missed: the bytes cannot be parsed.
			slog.Debug("capture: stream has a gap, ignoring", "src", s.src, "skip", r.Skip)
			s.stop()
			return
		}
		if len(s.buf)+len(r.Bytes) > maxHeader+MaxBody {
			slog.Warn("capture: request too large, ignoring", "src", s.src)
			s.stop()
			return
		}
		s.buf = append(s.buf, r.Bytes...)
	}
	if len(rs) > 0 {
		s.parse(rs[len(rs)-1].Seen)
	}
}

func (s *requestStream) ReassemblyComplete() { s.stop() }

func (s *requestStream) stop() {
	s.done = true
	s.buf = nil
}

// parse checks whether buf holds a complete request yet.
func (s *requestStream) parse(seen time.Time) {
	// Cheap early exit for anything that is not a POST (other requests, TLS, garbage).
	if n := min(len(s.buf), 5); !bytes.Equal(s.buf[:n], []byte("POST ")[:n]) {
		slog.Debug("capture: not a POST request, ignoring stream", "src", s.src)
		s.stop()
		return
	}
	// http.ReadRequest treats a header line cut at the end of the buffer as complete (and then
	// malformed), so only parse once the whole header block has arrived.
	if !bytes.Contains(s.buf, []byte("\r\n\r\n")) {
		if len(s.buf) > maxHeader {
			slog.Warn("capture: request headers too large, ignoring", "src", s.src)
			s.stop()
		}
		return
	}
	req, err := http.ReadRequest(bufio.NewReaderSize(bytes.NewReader(s.buf), 4096))
	if err != nil {
		slog.Debug("capture: not an HTTP request, ignoring stream", "src", s.src, "err", err)
		s.stop()
		return
	}
	if req.Method != http.MethodPost || req.URL.Path != informPath {
		slog.Debug("capture: ignoring request", "src", s.src, "method", req.Method, "path", req.URL.Path)
		s.stop()
		return
	}
	if req.ContentLength < 0 || req.ContentLength > MaxBody {
		slog.Warn("capture: unsupported Content-Length", "src", s.src, "length", req.ContentLength)
		s.stop()
		return
	}
	body := make([]byte, req.ContentLength)
	if n, err := io.ReadFull(req.Body, body); err != nil {
		slog.Debug("capture: inform request headers read, waiting for body", "src", s.src, "have", n, "want", req.ContentLength)
		return
	}
	s.stop()
	if len(body) < 14 {
		slog.Warn("capture: inform body too short, ignoring", "src", s.src, "length", len(body))
		return
	}
	if got := net.HardwareAddr(body[8:14]); !bytes.Equal(got, s.f.mac) {
		slog.Warn("capture: inform header MAC does not match, ignoring", "src", s.src, "got", got.String(), "want", s.f.mac.String())
		return
	}
	slog.Debug("capture: inform request complete", "src", s.src, "dst", s.dst, "bytes", len(body))
	s.f.result = &Inform{Body: body, Src: s.src, Dst: s.dst, Time: seen}
}

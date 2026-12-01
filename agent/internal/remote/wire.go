package remote

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"sync"
)

// Inside the encrypted connection everything is a frame: kind, stream, length, bytes. Both ends are ours and have
// proven who they are, but sizes are bounded all the same.
const (
	frameHello  = 'H' // what the session is for, and the answer
	frameData   = 'D'
	frameResize = 'R' // terminal: columns and rows
	frameExit   = 'X' // terminal: exit code
	frameOpen   = 'O' // tunnel: a new connection
	frameClose  = 'C' // tunnel: this side sends no more of this connection
	frameReset  = 'B' // tunnel: this connection is broken, in both directions
	frameCredit = 'W' // tunnel: the receiver has room for this many more bytes
	framePing   = 'P'

	maxFrame = 32 << 10
)

// Hello says what a session is for. It travels inside the encryption, so the server cannot change it.
type Hello struct {
	Kind   string `json:"kind"` // terminal or tunnel
	Target string `json:"target,omitempty"`
	Cols   uint16 `json:"cols,omitempty"`
	Rows   uint16 `json:"rows,omitempty"`
	Error  string `json:"error,omitempty"` // in the answer
}

type frame struct {
	kind   byte
	stream uint32
	data   []byte
}

type wire struct {
	r  io.Reader
	mu sync.Mutex
	w  io.Writer
}

func newWire(c io.ReadWriter) *wire { return &wire{r: c, w: c} }

func (w *wire) send(kind byte, stream uint32, data []byte) error {
	if len(data) > maxFrame {
		return errors.New("frame too large")
	}
	b := make([]byte, 9, 9+len(data))
	b[0] = kind
	binary.BigEndian.PutUint32(b[1:], stream)
	binary.BigEndian.PutUint32(b[5:], uint32(len(data)))
	w.mu.Lock()
	defer w.mu.Unlock()
	_, err := w.w.Write(append(b, data...))
	return err
}

func (w *wire) next() (frame, error) {
	var h [9]byte
	if _, err := io.ReadFull(w.r, h[:]); err != nil {
		return frame{}, err
	}
	n := binary.BigEndian.Uint32(h[5:])
	if n > maxFrame {
		return frame{}, errors.New("frame too large")
	}
	f := frame{kind: h[0], stream: binary.BigEndian.Uint32(h[1:]), data: make([]byte, n)}
	_, err := io.ReadFull(w.r, f.data)
	return f, err
}

func (w *wire) hello(h Hello) error {
	b, err := json.Marshal(h)
	if err != nil {
		return err
	}
	return w.send(frameHello, 0, b)
}

func (w *wire) readHello() (Hello, error) {
	var h Hello
	f, err := w.next()
	if err != nil {
		return h, err
	}
	if f.kind != frameHello {
		return h, errors.New("not a SiemLess session")
	}
	return h, json.Unmarshal(f.data, &h)
}

func u32(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }

package remote

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
)

const (
	window     = 256 << 10 // bytes of one connection that may be on their way
	maxStreams = 64
)

// mux carries the connections of a tunnel. A slow one holds up only itself: each side sends no more of a connection
// than the other said it has room for.
type mux struct {
	w    *wire
	dial func() (net.Conn, error) // agent: connects to the one target; approver: nil
	mu   sync.Mutex
	m    map[uint32]*stream
	last uint32
	done bool
	busy func()
}

type stream struct {
	conn   net.Conn
	credit int // that we may still send
	queue  [][]byte
	queued int
	room   *sync.Cond
	ended  bool // the other side sends no more
	over   int  // directions that are through
	dead   bool
}

func newMux(w *wire, dial func() (net.Conn, error), busy func()) *mux {
	return &mux{w: w, dial: dial, m: map[uint32]*stream{}, busy: busy}
}

func (m *mux) add(id uint32, c net.Conn) *stream {
	s := &stream{conn: c, credit: window, room: sync.NewCond(&m.mu)}
	m.m[id] = s
	return s
}

// carry is the approver's side: a program on this computer connected.
func (m *mux) carry(c net.Conn) error {
	m.mu.Lock()
	if m.done || len(m.m) >= maxStreams {
		m.mu.Unlock()
		c.Close()
		return errors.New("too many connections at once")
	}
	m.last++
	id := m.last
	s := m.add(id, c)
	m.mu.Unlock()
	if err := m.w.send(frameOpen, id, nil); err != nil {
		m.drop(id)
		return err
	}
	go m.out(id, s)
	go m.in(id, s)
	return nil
}

// run handles what the other side sends, until the session ends.
func (m *mux) run() error {
	defer m.stop()
	for {
		f, err := m.w.next()
		if err != nil {
			return err
		}
		if f.kind != framePing {
			m.busy()
		}
		switch f.kind {
		case frameOpen:
			if err := m.open(f.stream); err != nil {
				return err
			}
		case frameData:
			m.mu.Lock()
			s := m.m[f.stream]
			if s != nil && !s.dead && !s.ended {
				if s.queued += len(f.data); s.queued > window {
					m.mu.Unlock()
					return errors.New("the other side sent more than there was room for")
				}
				if len(f.data) > 0 {
					s.queue = append(s.queue, f.data)
				}
				s.room.Broadcast()
			}
			m.mu.Unlock()
		case frameCredit:
			if len(f.data) != 4 {
				return errors.New("bad frame")
			}
			m.mu.Lock()
			if s := m.m[f.stream]; s != nil {
				n := binary.BigEndian.Uint32(f.data)
				if n > window || s.credit+int(n) > window {
					m.mu.Unlock()
					return errors.New("bad frame")
				}
				s.credit += int(n)
				s.room.Broadcast()
			}
			m.mu.Unlock()
		case frameClose:
			m.mu.Lock()
			if s := m.m[f.stream]; s != nil {
				s.ended = true
				s.room.Broadcast()
			}
			m.mu.Unlock()
		case frameReset:
			m.drop(f.stream)
		case framePing:
		default:
			return errors.New("bad frame")
		}
	}
}

func (m *mux) open(id uint32) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.dial == nil || m.m[id] != nil || id <= m.last {
		return errors.New("bad frame")
	}
	m.last = id
	if len(m.m) >= maxStreams {
		go m.w.send(frameReset, id, nil)
		return nil
	}
	s := m.add(id, nil)
	go func() {
		c, err := m.dial()
		m.mu.Lock()
		if err == nil && s.dead {
			err = errors.New("gone")
			c.Close()
		}
		if err != nil {
			m.mu.Unlock()
			m.reset(id)
			return
		}
		s.conn = c
		m.mu.Unlock()
		go m.out(id, s)
		m.in(id, s)
	}()
	return nil
}

// in hands what arrived to the local connection, and says when there is room again.
func (m *mux) in(id uint32, s *stream) {
	for {
		m.mu.Lock()
		for len(s.queue) == 0 && !s.ended && !s.dead {
			s.room.Wait()
		}
		if s.dead || len(s.queue) == 0 {
			dead := s.dead
			m.mu.Unlock()
			if !dead {
				if t, ok := s.conn.(interface{ CloseWrite() error }); ok { // the answer may still be on its way back
					_ = t.CloseWrite()
				}
			}
			m.half(id, s)
			return
		}
		b := s.queue[0]
		s.queue = s.queue[1:]
		m.mu.Unlock()
		if _, err := s.conn.Write(b); err != nil {
			m.reset(id)
			return
		}
		m.mu.Lock()
		s.queued -= len(b)
		m.mu.Unlock()
		if m.w.send(frameCredit, id, u32(uint32(len(b)))) != nil {
			return
		}
	}
}

// out sends what the local connection says, as far as the other side has room.
func (m *mux) out(id uint32, s *stream) {
	buf := make([]byte, maxFrame)
	for {
		m.mu.Lock()
		for s.credit == 0 && !s.dead {
			s.room.Wait()
		}
		n, dead := min(s.credit, len(buf)), s.dead
		m.mu.Unlock()
		if dead {
			return
		}
		n, err := s.conn.Read(buf[:n])
		if n > 0 {
			m.mu.Lock()
			s.credit -= n
			m.mu.Unlock()
			m.busy()
			if m.w.send(frameData, id, buf[:n]) != nil {
				return
			}
		}
		if err != nil {
			if !errors.Is(err, io.EOF) {
				m.reset(id)
				return
			}
			_ = m.w.send(frameClose, id, nil)
			m.half(id, s)
			return
		}
	}
}

// half is called by each direction when it is through. The second one closes the connection.
func (m *mux) half(id uint32, s *stream) {
	m.mu.Lock()
	s.over++
	over := s.over == 2
	m.mu.Unlock()
	if over {
		m.drop(id)
	}
}

// reset gives a connection up, and tells the other side, where a program may be waiting on it.
func (m *mux) reset(id uint32) {
	_ = m.w.send(frameReset, id, nil)
	m.drop(id)
}

func (m *mux) drop(id uint32) {
	m.mu.Lock()
	s := m.m[id]
	delete(m.m, id)
	m.mu.Unlock()
	if s != nil {
		m.kill(s)
	}
}

func (m *mux) kill(s *stream) {
	m.mu.Lock()
	s.dead = true
	c := s.conn
	s.room.Broadcast()
	m.mu.Unlock()
	if c != nil {
		c.Close()
	}
}

func (m *mux) stop() {
	m.mu.Lock()
	m.done = true
	all := m.m
	m.m = map[uint32]*stream{}
	m.mu.Unlock()
	for _, s := range all {
		m.kill(s)
	}
}

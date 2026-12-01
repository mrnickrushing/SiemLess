// Package tail reads new complete lines from log files, remembering byte offsets.
package tail

import (
	"bytes"
	"io"
	"os"
)

// MaxRead bounds one read per file per cycle so a huge backlog drains in chunks.
const MaxRead = 4 << 20

// ReadNew returns complete lines written since offset and the new offset.
// A file smaller than the offset was truncated or rotated: start again from 0.
// A missing file is not an error (nothing to read yet).
func ReadNew(path string, offset int64) ([]string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, offset, nil
		}
		return nil, offset, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, offset, err
	}
	if st.Size() < offset {
		offset = 0
	}
	if st.Size() == offset {
		return nil, offset, nil
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return nil, offset, err
	}
	buf := make([]byte, min(st.Size()-offset, MaxRead))
	n, err := io.ReadFull(f, buf)
	if err != nil && err != io.ErrUnexpectedEOF {
		return nil, offset, err
	}
	buf = buf[:n]
	last := bytes.LastIndexByte(buf, '\n')
	if last < 0 {
		if int64(n) == MaxRead { // one enormous line: ship it in pieces rather than stall forever
			return []string{string(buf)}, offset + int64(n), nil
		}
		return nil, offset, nil // partial line; wait for the newline
	}
	var lines []string
	for _, ln := range bytes.Split(buf[:last], []byte{'\n'}) {
		if s := string(bytes.TrimRight(ln, "\r")); s != "" {
			lines = append(lines, s)
		}
	}
	return lines, offset + int64(last) + 1, nil
}

// End is the size of a file: where to start to read only what is written from now on. A missing file is empty.
func End(path string) (int64, error) {
	st, err := os.Stat(path)
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return st.Size(), nil
}

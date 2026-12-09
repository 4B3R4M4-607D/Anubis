package webui

import (
	"bytes"
	"io"
	"os"
)

// spillBuffer keeps small pages in memory and spills larger ones to an unlinked
// private file. Nothing is sent until rendering succeeds.
type spillBuffer struct {
	memory bytes.Buffer
	file   *os.File
}

func (b *spillBuffer) Write(p []byte) (int, error) {
	if b.file == nil && b.memory.Len()+len(p) <= 16<<20 {
		return b.memory.Write(p)
	}
	if b.file == nil {
		f, err := os.CreateTemp("", "anubis-page-*")
		if err != nil {
			return 0, err
		}
		if err = os.Remove(f.Name()); err != nil {
			f.Close()
			return 0, err
		}
		b.file = f
		if _, err = b.memory.WriteTo(f); err != nil {
			return 0, err
		}
		b.memory = bytes.Buffer{}
	}
	return b.file.Write(p)
}

func (b *spillBuffer) WriteTo(w io.Writer) (int64, error) {
	if b.file == nil {
		return b.memory.WriteTo(w)
	}
	if _, err := b.file.Seek(0, io.SeekStart); err != nil {
		return 0, err
	}
	return io.Copy(w, b.file)
}

func (b *spillBuffer) Close() error {
	if b.file != nil {
		return b.file.Close()
	}
	return nil
}

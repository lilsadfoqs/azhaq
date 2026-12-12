package main

import (
	"bufio"
	"errors"
	"io"
	"testing"
)

type failedOutput struct{}

func (failedOutput) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestFailedRowOutput(t *testing.T) {
	var out outputErrors
	out.wrote(0, io.ErrClosedPipe)
	out.check(io.ErrShortWrite)
	if !errors.Is(out.err(), io.ErrClosedPipe) {
		t.Fatalf("lost first write failure: %v", out.err())
	}
	w := &writer{w: bufio.NewWriter(failedOutput{})}
	w.lineRaw([]byte("{}"))
	if err := w.close(); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("lost flush failure: %v", err)
	}
}

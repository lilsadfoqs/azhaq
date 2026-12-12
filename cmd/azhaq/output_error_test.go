package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"strings"
	"testing"
)

type failedOutput struct{}

func (failedOutput) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestOutputFailureAtExit(t *testing.T) {
	var out outputErrors
	out.check(io.ErrClosedPipe)
	for _, tc := range []struct {
		command error
		code    int
		message string
	}{
		{nil, exitError, ""},
		{flag.ErrHelp, exitError, ""},
		{exitErr{code: 3}, 3, ""},
		{exitErr{code: exitLimit, msg: "capped"}, exitLimit, "capped"},
		{errors.New("command failed"), exitError, "command failed"},
	} {
		var code int
		got := captureStderr(t, func() { code = finishCommand(nil, tc.command, out.err()) })
		if code != tc.code || !strings.Contains(got, tc.message) || strings.Count(got, out.err().Error()) != 1 {
			t.Errorf("command %v: exit %d, stderr %q", tc.command, code, got)
		}
	}
}

func TestCappedOutputFailureJSON(t *testing.T) {
	var out outputErrors
	out.check(io.ErrClosedPipe)
	var code int
	got := captureStderr(t, func() {
		code = finishCommand([]string{"run", "-json"}, exitErr{code: exitLimit, msg: "capped"}, out.err())
	})
	var summary struct {
		Exit  int
		Error string
	}
	if err := json.Unmarshal([]byte(got), &summary); err != nil || summary.Exit != code || code != exitLimit || !strings.Contains(summary.Error, "capped") || !strings.Contains(summary.Error, out.err().Error()) {
		t.Fatalf("exit %d, stderr %q: %v", code, got, err)
	}
}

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

package main

import (
	"fmt"
	"sync/atomic"
)

// Callbacks writing rows or status lines can run concurrently and cannot
// return an error. Keep the first failure until the CLI chooses its exit code.
type outputErrors struct {
	first atomic.Pointer[error]
}

var cliOutput outputErrors

func (o *outputErrors) check(err error) {
	if err != nil {
		o.first.CompareAndSwap(nil, &err)
	}
}

func (o *outputErrors) wrote(_ int, err error) { o.check(err) }

func (o *outputErrors) err() error {
	if first := o.first.Load(); first != nil {
		return fmt.Errorf("writing output: %w", *first)
	}
	return nil
}

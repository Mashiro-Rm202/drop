//go:build !windows

package main

import (
	"os"
	"os/exec"
)

func noEcho() (restore func(), ok bool) {
	if !isTerminal(os.Stdin) {
		return nil, false
	}
	stty := func(arg string) error {
		c := exec.Command("stty", arg)
		c.Stdin = os.Stdin
		return c.Run()
	}
	if stty("-echo") != nil {
		return nil, false
	}
	return func() { stty("echo") }, true
}

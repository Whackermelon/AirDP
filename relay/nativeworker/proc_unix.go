//go:build !windows

package main

import (
	"os"
	"os/exec"
)

func newShellCmd(cmdline string) *exec.Cmd {
	shell := os.Getenv("SHELL")
	if shell == "" {
		shell = "/bin/sh"
	}
	return exec.Command(shell, "-c", cmdline)
}

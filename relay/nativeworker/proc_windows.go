//go:build windows

package main

import (
	"os"
	"os/exec"
	"syscall"
)

func newShellCmd(cmdline string) *exec.Cmd {
	comspec := os.Getenv("ComSpec")
	if comspec == "" {
		comspec = "cmd.exe"
	}
	raw := `"` + comspec + `" /Q /D /S /C "` + cmdline + `"`
	cmd := exec.Command(comspec)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CmdLine:    raw,
		HideWindow: true,
	}
	return cmd
}

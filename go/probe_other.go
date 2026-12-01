//go:build !windows

package licenserail

import "os/exec"

func hideWindow(*exec.Cmd) {}

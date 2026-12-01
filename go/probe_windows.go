//go:build windows

package licenserail

import (
	"os/exec"
	"syscall"
)

// hideWindow starts a probe (PowerShell, reg, cmd) without flashing a console window in a GUI app.
func hideWindow(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000} // CREATE_NO_WINDOW
}

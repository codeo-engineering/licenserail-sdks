//go:build windows

package main

import (
	"bufio"
	"os"
	"syscall"
	"unsafe"
)

var (
	kernel32           = syscall.NewLazyDLL("kernel32.dll")
	procGetConsoleMode = kernel32.NewProc("GetConsoleMode")
	procSetConsoleMode = kernel32.NewProc("SetConsoleMode")
)

const enableEchoInput = 0x0004

// readSecret reads a line from the console with echo turned off (the Lemon Squeezy API key is never shown).
func readSecret() (string, error) {
	h := syscall.Handle(os.Stdin.Fd())
	var mode uint32
	if r, _, _ := procGetConsoleMode.Call(uintptr(h), uintptr(unsafe.Pointer(&mode))); r != 0 {
		procSetConsoleMode.Call(uintptr(h), uintptr(mode&^enableEchoInput))
		defer procSetConsoleMode.Call(uintptr(h), uintptr(mode))
	}
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	return line, nil
}

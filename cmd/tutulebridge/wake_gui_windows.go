//go:build gui && windows

package main

import (
	"syscall"
	"unsafe"
)

var (
	user32dll      = syscall.NewLazyDLL("user32.dll")
	procFindWindow = user32dll.NewProc("FindWindowW")
	procShowWindow = user32dll.NewProc("ShowWindow")
	procSetFg      = user32dll.NewProc("SetForegroundWindow")
	procMessageBox = user32dll.NewProc("MessageBoxW")
)

// wakeExistingWindow brings the already-running Tutulebridge window forward.
func wakeExistingWindow() bool {
	title, _ := syscall.UTF16PtrFromString("Tutulebridge")
	h, _, _ := procFindWindow.Call(0, uintptr(ptr(title)))
	if h == 0 {
		return false
	}
	procShowWindow.Call(h, 9) // SW_RESTORE
	procSetFg.Call(h)
	return true
}

func ptr(p *uint16) unsafe.Pointer { return unsafe.Pointer(p) }

func showErrorBox(msg string) {
	text, _ := syscall.UTF16PtrFromString(msg)
	title, _ := syscall.UTF16PtrFromString("Tutulebridge")
	procMessageBox.Call(0, uintptr(ptr(text)), uintptr(ptr(title)), 0x10)
}

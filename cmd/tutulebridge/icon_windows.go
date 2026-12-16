//go:build gui && windows

package main

import (
	_ "embed"
	"os"
	"path/filepath"
	"syscall"
	"time"
	"unsafe"
)

//go:embed icon.ico
var windowIconICO []byte

var (
	procIconFindWindow = user32.NewProc("FindWindowW")

	procIconSendMessage = user32.NewProc("SendMessageW")
)

// setWindowIcon explicitly sets the title-bar/taskbar icon to the
// rabbit ico (Wails otherwise shows a default icon on some builds).
func setWindowIcon() {
	tmp := filepath.Join(os.TempDir(), "tutulebridge-icon.ico")
	if err := os.WriteFile(tmp, windowIconICO, 0o600); err != nil {
		return
	}
	pathPtr, err := syscall.UTF16PtrFromString(tmp)
	if err != nil {
		return
	}
	titlePtr, _ := syscall.UTF16PtrFromString("Tutulebridge")
	const (
		imageIcon      = 1
		lrLoadFromFile = 0x0010
		wmSetIcon      = 0x0080
		iconSmall      = 0
		iconBig        = 1
	)
	for i := 0; i < 50; i++ {
		hwnd, _, _ := procIconFindWindow.Call(0, uintptr(unsafe.Pointer(titlePtr)))
		if hwnd != 0 {
			for _, spec := range [][2]uintptr{{iconSmall, 16}, {iconBig, 32}} {
				hicon, _, _ := procLoadImage.Call(0, uintptr(unsafe.Pointer(pathPtr)),
					imageIcon, spec[1], spec[1], lrLoadFromFile)
				if hicon != 0 {
					procIconSendMessage.Call(hwnd, wmSetIcon, spec[0], hicon)
				}
			}
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
}

//go:build windows

package main

import (
	_ "embed"
	"os"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

//go:embed icon.ico
var trayICO []byte

func processAlive(pid int) bool {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	var code uint32
	if err := windows.GetExitCodeProcess(h, &code); err != nil {
		return false
	}
	return code == 259 // STILL_ACTIVE
}

// Minimal tray icon via Shell_NotifyIcon. Best-effort: failures are silent,
// the panel and CLI remain the primary interface.
var (
	shell32           = syscall.NewLazyDLL("shell32.dll")
	user32            = syscall.NewLazyDLL("user32.dll")
	procNotifyIcon    = shell32.NewProc("Shell_NotifyIconW")
	procCreateWindow  = user32.NewProc("CreateWindowExW")
	procRegisterCls   = user32.NewProc("RegisterClassExW")
	procDefWindow     = user32.NewProc("DefWindowProcW")
	procGetMessage    = user32.NewProc("GetMessageW")
	procTranslate     = user32.NewProc("TranslateMessage")
	procDispatch      = user32.NewProc("DispatchMessageW")
	procLoadIcon      = user32.NewProc("LoadIconW")
	procLoadImage     = user32.NewProc("LoadImageW")
	procCreateMenu    = user32.NewProc("CreatePopupMenu")
	procAppendMenu    = user32.NewProc("AppendMenuW")
	procTrackMenu     = user32.NewProc("TrackPopupMenu")
	procDestroyMenu   = user32.NewProc("DestroyMenu")
	procSetForeground = user32.NewProc("SetForegroundWindow")
	procPostQuit      = user32.NewProc("PostQuitMessage")
)

type wndClassEx struct {
	Size       uint32
	Style      uint32
	WndProc    uintptr
	ClsExtra   int32
	WndExtra   int32
	Instance   uintptr
	Icon       uintptr
	Cursor     uintptr
	Background uintptr
	MenuName   *uint16
	ClassName  *uint16
	IconSm     uintptr
}

type notifyIconData struct {
	Size            uint32
	Wnd             uintptr
	ID              uint32
	Flags           uint32
	CallbackMessage uint32
	Icon            uintptr
	Tip             [128]uint16
}

type msg struct {
	Wnd     uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      struct{ X, Y int32 }
}

const (
	wmTray    = 0x8001
	wmDestroy = 0x0002
	wmCommand = 0x0111
	nimAdd    = 0x0
	nimDelete = 0x2
	nifIcon   = 0x2
	nifTip    = 0x4
	nifMsg    = 0x1
	wmRButton = 0x0205
	wmLButton = 0x0202
)

func startTray(onOpen func(), onExit func()) {
	go func() {
		defer func() { _ = recover() }()
		className, _ := syscall.UTF16PtrFromString("TutulebridgeTray")
		var hwnd uintptr
		wndProc := syscall.NewCallback(func(h uintptr, message uint32, wParam, lParam uintptr) uintptr {
			switch message {
			case wmTray:
				if lParam == wmLButton {
					onOpen()
				} else if lParam == wmRButton {
					menu, _, _ := procCreateMenu.Call()
					openText, _ := syscall.UTF16PtrFromString("Open panel")
					exitText, _ := syscall.UTF16PtrFromString("Exit")
					procAppendMenu.Call(menu, 0, 1, uintptr(unsafe.Pointer(openText)))
					procAppendMenu.Call(menu, 0, 2, uintptr(unsafe.Pointer(exitText)))
					procSetForeground.Call(h)
					var pt struct{ X, Y int32 }
					user32.NewProc("GetCursorPos").Call(uintptr(unsafe.Pointer(&pt)))
					// TPM_RETURNCMD (0x0100): TrackPopupMenu returns the
					// chosen id and does NOT send WM_COMMAND. Dispatch
					// the return value directly or Exit does nothing.
					cmdID, _, _ := procTrackMenu.Call(menu, 0x0100,
						uintptr(pt.X), uintptr(pt.Y), 0, h, 0)
					procDestroyMenu.Call(menu)
					switch cmdID {
					case 1:
						onOpen()
					case 2:
						go onExit()
					}
				}
				return 0
			case wmCommand:
				switch wParam {
				case 1:
					onOpen()
				case 2:
					onExit()
				}
				return 0
			case wmDestroy:
				procPostQuit.Call(0)
				return 0
			}
			r, _, _ := procDefWindow.Call(h, uintptr(message), wParam, lParam)
			return r
		})
		wc := wndClassEx{WndProc: wndProc, ClassName: className}
		wc.Size = uint32(unsafe.Sizeof(wc))
		if r, _, _ := procRegisterCls.Call(uintptr(unsafe.Pointer(&wc))); r == 0 {
			return
		}
		h, _, _ := procCreateWindow.Call(0, uintptr(unsafe.Pointer(className)),
			uintptr(unsafe.Pointer(className)), 0, 0, 0, 0, 0, 0, 0, 0, 0)
		if h == 0 {
			return
		}
		hwnd = h
		icon, _, _ := procLoadIcon.Call(0, 32512) // IDI_APPLICATION fallback
		// Embedded rabbit logo: write to temp file and LoadImage it, so the
		// tray icon works wherever the exe lives.
		if tmp, err := os.CreateTemp("", "tutulebridge-tray-*.ico"); err == nil {
			tmp.Write(trayICO)
			tmp.Close()
			defer os.Remove(tmp.Name())
			if p, err := syscall.UTF16PtrFromString(tmp.Name()); err == nil {
				if h, _, _ := procLoadImage.Call(0, uintptr(unsafe.Pointer(p)), 1, 32, 32, 0x10); h != 0 {
					icon = h
				}
			}
		}
		nid := notifyIconData{Wnd: hwnd, ID: 1, Flags: nifIcon | nifTip | nifMsg,
			CallbackMessage: wmTray, Icon: icon}
		nid.Size = uint32(unsafe.Sizeof(nid))
		tip, _ := syscall.UTF16FromString("Tutulebridge")
		copy(nid.Tip[:], tip)
		procNotifyIcon.Call(nimAdd, uintptr(unsafe.Pointer(&nid)))
		defer procNotifyIcon.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))
		var m msg
		for {
			r, _, _ := procGetMessage.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
			if int32(r) <= 0 {
				break
			}
			procTranslate.Call(uintptr(unsafe.Pointer(&m)))
			procDispatch.Call(uintptr(unsafe.Pointer(&m)))
		}
		_ = os.Stdout
	}()
}

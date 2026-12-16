//go:build windows

package bridge

import (
	"sort"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

type processInfo struct {
	Name           string `json:"name"`
	PID            int32  `json:"pid"`
	ExecutablePath string `json:"executable_path"`
	ParentPID      int32  `json:"parent_pid"`
	StartedAt      string `json:"started_at"`
}

func filetimeToTime(ft windows.Filetime) time.Time {
	ticks := int64(ft.HighDateTime)<<32 | int64(ft.LowDateTime)
	if ticks == 0 {
		return time.Time{}
	}
	return time.Unix(0, (ticks-116444736000000000)*100).UTC()
}

func processDetails(pid uint32) (string, string) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", ""
	}
	defer windows.CloseHandle(h)
	var buf [32768]uint16
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil || size == 0 {
		return "", ""
	}
	var creation, exit, kernel, user windows.Filetime
	started := ""
	if err := windows.GetProcessTimes(h, &creation, &exit, &kernel, &user); err == nil {
		if t := filetimeToTime(creation); !t.IsZero() {
			started = t.Format(time.RFC3339)
		}
	}
	return windows.UTF16ToString(buf[:size]), started
}

// listProcesses enumerates processes with Toolhelp32. Entries whose
// handles cannot be opened (system processes) are kept with an empty
// exe path instead of failing the whole list. Read-only.
func (b *Bridge) listProcesses() (string, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(snap)
	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err := windows.Process32First(snap, &entry); err != nil {
		return "", err
	}
	out := []processInfo{}
	for {
		name := windows.UTF16ToString(entry.ExeFile[:])
		exe, started := processDetails(entry.ProcessID)
		out = append(out, processInfo{Name: name, PID: int32(entry.ProcessID), ExecutablePath: exe, ParentPID: int32(entry.ParentProcessID), StartedAt: started})
		if len(out) >= 2000 {
			break
		}
		if err := windows.Process32Next(snap, &entry); err != nil {
			break
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PID < out[j].PID })
	return jsonText(out), nil
}

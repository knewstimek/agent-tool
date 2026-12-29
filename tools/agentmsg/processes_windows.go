package agentmsg

import (
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// runningProcesses skips processes this user may not read, such as elevated ones.
func runningProcesses(name string) ([]process, error) {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(snapshot)
	var found []process
	entry := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	for err = windows.Process32First(snapshot, &entry); err == nil; err = windows.Process32Next(snapshot, &entry) {
		if strings.EqualFold(windows.UTF16ToString(entry.ExeFile[:]), name+".exe") {
			if p, err := readProcess(entry.ProcessID); err == nil {
				found = append(found, p)
			}
		}
	}
	return found, nil
}

// readProcess reads the parameter block of a process, because Windows has no
// call that returns the working directory of another one.
func readProcess(pid uint32) (process, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_VM_READ, false, pid)
	if err != nil {
		return process{}, err
	}
	defer windows.CloseHandle(h)
	var info windows.PROCESS_BASIC_INFORMATION
	if err := windows.NtQueryInformationProcess(h, windows.ProcessBasicInformation, unsafe.Pointer(&info), uint32(unsafe.Sizeof(info)), nil); err != nil {
		return process{}, err
	}
	read := func(address, to unsafe.Pointer, size uintptr) error {
		return windows.ReadProcessMemory(h, uintptr(address), (*byte)(to), size, nil)
	}
	var peb windows.PEB
	if err := read(unsafe.Pointer(info.PebBaseAddress), unsafe.Pointer(&peb), unsafe.Offsetof(peb.ProcessParameters)+unsafe.Sizeof(peb.ProcessParameters)); err != nil {
		return process{}, err
	}
	var params windows.RTL_USER_PROCESS_PARAMETERS
	if err := read(unsafe.Pointer(peb.ProcessParameters), unsafe.Pointer(&params), unsafe.Offsetof(params.CommandLine)+unsafe.Sizeof(params.CommandLine)); err != nil {
		return process{}, err
	}
	text := func(s windows.NTUnicodeString) (string, error) {
		if s.Length < 2 {
			return "", nil
		}
		buf := make([]uint16, s.Length/2)
		err := read(unsafe.Pointer(s.Buffer), unsafe.Pointer(&buf[0]), uintptr(len(buf))*2)
		return windows.UTF16ToString(buf), err
	}
	line, err := text(params.CommandLine)
	if err != nil {
		return process{}, err
	}
	dir, err := text(params.CurrentDirectory.DosPath)
	if err != nil {
		return process{}, err
	}
	args, err := windows.DecomposeCommandLine(line)
	return process{args: args, dir: dir}, err
}

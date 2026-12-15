//go:build windows

package sandbox

import (
	"fmt"
	"syscall"
	"unsafe"
)

var (
	modkernel32                  = syscall.NewLazyDLL("kernel32.dll")
	procCreateJobObjectW         = modkernel32.NewProc("CreateJobObjectW")
	procSetInformationJobObject  = modkernel32.NewProc("SetInformationJobObject")
	procAssignProcessToJobObject = modkernel32.NewProc("AssignProcessToJobObject")
	procOpenProcess              = modkernel32.NewProc("OpenProcess")
	procCloseHandle              = modkernel32.NewProc("CloseHandle")
)

const (
	jobObjectExtendedLimitInformation = 9
	jobObjectLimitKillOnJobClose      = 0x2000
	processSetQuota                   = 0x0100
	processTerminate                  = 0x0001
)

type ioCounters struct {
	ReadOperationCount  uint64
	WriteOperationCount uint64
	OtherOperationCount uint64
	ReadTransferCount   uint64
	WriteTransferCount  uint64
	OtherTransferCount  uint64
}

type jobBasicLimit struct {
	PerProcessUserTimeLimit int64
	PerJobUserTimeLimit     int64
	LimitFlags              uint32
	MinimumWorkingSetSize   uintptr
	MaximumWorkingSetSize   uintptr
	ActiveProcessLimit      uint32
	Affinity                uintptr
	PriorityClass           uint32
	SchedulingClass         uint32
}

type jobExtendedLimit struct {
	Basic                 jobBasicLimit
	Io                    ioCounters
	ProcessMemoryLimit    uintptr
	JobMemoryLimit        uintptr
	PeakProcessMemoryUsed uintptr
	PeakJobMemoryUsed     uintptr
}

// BindJob places pid in a job that ends when the returned function runs or
// the parent process exits. Closing the job handle kills the child, so a
// crashed kfuse does not leave an overnight agent behind.
func BindJob(pid int) (func(), error) {
	noop := func() {}
	if pid <= 0 {
		return noop, fmt.Errorf("job object: invalid pid")
	}
	job, _, err := procCreateJobObjectW.Call(0, 0)
	if job == 0 {
		return noop, fmt.Errorf("CreateJobObjectW: %v", err)
	}
	info := jobExtendedLimit{}
	info.Basic.LimitFlags = jobObjectLimitKillOnJobClose
	ok, _, err := procSetInformationJobObject.Call(
		job,
		jobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)),
		uintptr(unsafe.Sizeof(info)),
	)
	if ok == 0 {
		procCloseHandle.Call(job)
		return noop, fmt.Errorf("SetInformationJobObject: %v", err)
	}
	procHandle, _, err := procOpenProcess.Call(processSetQuota|processTerminate, 0, uintptr(pid))
	if procHandle == 0 {
		procCloseHandle.Call(job)
		return noop, fmt.Errorf("OpenProcess: %v", err)
	}
	ok, _, err = procAssignProcessToJobObject.Call(job, procHandle)
	procCloseHandle.Call(procHandle)
	if ok == 0 {
		procCloseHandle.Call(job)
		return noop, fmt.Errorf("AssignProcessToJobObject: %v", err)
	}
	return func() { procCloseHandle.Call(job) }, nil
}

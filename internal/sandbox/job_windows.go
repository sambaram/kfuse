//go:build windows

package sandbox

import (
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const jobActiveProcessLimit = 64

func containmentSupported() bool { return true }

var procNtResumeProcess = windows.NewLazySystemDLL("ntdll.dll").NewProc("NtResumeProcess")

// BindJob places pid in a job that ends when the returned function runs or the
// parent process exits. Active-process limits stop a runaway agent from
// forking without bound, while kill-on-close prevents orphaned process trees.
func BindJob(pid int) (func(), error) {
	return bindJob(pid, jobActiveProcessLimit)
}

func bindJob(pid int, activeProcessLimit uint32) (func(), error) {
	noop := func() {}
	if pid <= 0 {
		return noop, fmt.Errorf("job object: invalid pid")
	}
	if activeProcessLimit == 0 {
		return noop, fmt.Errorf("job object: invalid active-process limit")
	}
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return noop, fmt.Errorf("CreateJobObject: %w", err)
	}
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	info.BasicLimitInformation.LimitFlags =
		windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | windows.JOB_OBJECT_LIMIT_ACTIVE_PROCESS
	info.BasicLimitInformation.ActiveProcessLimit = activeProcessLimit
	ok, err := windows.SetInformationJobObject(
		job,
		windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)),
		uint32(unsafe.Sizeof(info)),
	)
	if ok == 0 {
		_ = windows.CloseHandle(job)
		return noop, fmt.Errorf("SetInformationJobObject: %w", err)
	}
	process, err := windows.OpenProcess(
		windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE,
		false,
		uint32(pid),
	)
	if err != nil {
		_ = windows.CloseHandle(job)
		return noop, fmt.Errorf("OpenProcess: %w", err)
	}
	err = windows.AssignProcessToJobObject(job, process)
	_ = windows.CloseHandle(process)
	if err != nil {
		_ = windows.CloseHandle(job)
		return noop, fmt.Errorf("AssignProcessToJobObject: %w", err)
	}
	return func() { _ = windows.CloseHandle(job) }, nil
}

func suspendForContainment(attr *syscall.SysProcAttr) *syscall.SysProcAttr {
	if attr == nil {
		attr = &syscall.SysProcAttr{}
	}
	attr.CreationFlags |= windows.CREATE_SUSPENDED
	return attr
}

func resumeContainment(pid int) error {
	if pid <= 0 {
		return fmt.Errorf("resume process: invalid pid")
	}
	process, err := windows.OpenProcess(windows.PROCESS_SUSPEND_RESUME, false, uint32(pid))
	if err != nil {
		return fmt.Errorf("open suspended process: %w", err)
	}
	defer windows.CloseHandle(process)
	if err := procNtResumeProcess.Find(); err != nil {
		return fmt.Errorf("find NtResumeProcess: %w", err)
	}
	status, _, _ := procNtResumeProcess.Call(uintptr(process))
	if status != 0 {
		return fmt.Errorf("NtResumeProcess: status 0x%x", status)
	}
	return nil
}

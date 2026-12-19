//go:build windows

package autowire

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"syscall"
	"unicode/utf16"
	"unsafe"
)

const (
	regSZ       = syscall.REG_SZ
	regExpandSZ = syscall.REG_EXPAND_SZ
)

var (
	advapi32           = syscall.NewLazyDLL("advapi32.dll")
	procRegSetValueExW = advapi32.NewProc("RegSetValueExW")
	procRegDeleteValue = advapi32.NewProc("RegDeleteValueW")
)

type windowsEnvStore struct{}

func newPlatformUserEnvStore() userEnvStore {
	return windowsEnvStore{}
}

func openEnvironmentKey(access uint32) (syscall.Handle, error) {
	subkey, err := syscall.UTF16PtrFromString("Environment")
	if err != nil {
		return 0, err
	}
	var key syscall.Handle
	if err := syscall.RegOpenKeyEx(syscall.HKEY_CURRENT_USER, subkey, 0, access, &key); err != nil {
		return 0, err
	}
	return key, nil
}

func (windowsEnvStore) Get(name string) (string, bool, error) {
	key, err := openEnvironmentKey(syscall.KEY_READ)
	if err != nil {
		return "", false, fmt.Errorf("open HKCU\\Environment: %w", err)
	}
	defer func() { _ = syscall.RegCloseKey(key) }()

	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return "", false, err
	}
	var valueType uint32
	var size uint32
	err = syscall.RegQueryValueEx(key, namePtr, nil, &valueType, nil, &size)
	if err != nil {
		if errors.Is(err, syscall.ERROR_FILE_NOT_FOUND) {
			return "", false, nil
		}
		if !errors.Is(err, syscall.ERROR_MORE_DATA) {
			return "", false, fmt.Errorf("query HKCU\\Environment %s: %w", name, err)
		}
	}
	if size == 0 {
		return "", true, nil
	}
	if size > 16<<20 {
		return "", false, fmt.Errorf("registry value %s is too large", name)
	}
	buf := make([]byte, size)
	actual := size
	if err := syscall.RegQueryValueEx(key, namePtr, nil, &valueType, &buf[0], &actual); err != nil {
		return "", false, fmt.Errorf("query HKCU\\Environment %s: %w", name, err)
	}
	if valueType != regSZ && valueType != regExpandSZ {
		return "", false, fmt.Errorf("registry value %s has unsupported type %d", name, valueType)
	}
	if actual > size {
		actual = size
	}
	n := int(actual) / 2
	u := make([]uint16, n)
	for i := 0; i < n; i++ {
		u[i] = uint16(buf[2*i]) | uint16(buf[2*i+1])<<8
	}
	value := string(utf16.Decode(u))
	value = strings.TrimRight(value, "\x00")
	return value, true, nil
}

func (windowsEnvStore) Set(name, value string) error {
	key, err := openEnvironmentKey(syscall.KEY_QUERY_VALUE | syscall.KEY_SET_VALUE)
	if err != nil {
		return fmt.Errorf("open HKCU\\Environment: %w", err)
	}
	defer func() { _ = syscall.RegCloseKey(key) }()

	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	encoded := utf16.Encode([]rune(value))
	encoded = append(encoded, 0)
	valueType := uintptr(regSZ)
	if strings.EqualFold(name, envPath) {
		valueType = uintptr(regExpandSZ)
	}
	var data uintptr
	if len(encoded) > 0 {
		data = uintptr(unsafe.Pointer(&encoded[0]))
	}
	rc, _, _ := procRegSetValueExW.Call(
		uintptr(key),
		uintptr(unsafe.Pointer(namePtr)),
		0,
		valueType,
		data,
		uintptr(len(encoded)*2),
	)
	runtime.KeepAlive(namePtr)
	runtime.KeepAlive(encoded)
	if rc != 0 {
		return fmt.Errorf("set HKCU\\Environment %s: %w", name, syscall.Errno(rc))
	}
	return nil
}

func (windowsEnvStore) Delete(name string) error {
	key, err := openEnvironmentKey(syscall.KEY_QUERY_VALUE | syscall.KEY_SET_VALUE)
	if err != nil {
		return fmt.Errorf("open HKCU\\Environment: %w", err)
	}
	defer func() { _ = syscall.RegCloseKey(key) }()

	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	rc, _, _ := procRegDeleteValue.Call(
		uintptr(key),
		uintptr(unsafe.Pointer(namePtr)),
	)
	runtime.KeepAlive(namePtr)
	if rc == 0 {
		return nil
	}
	errno := syscall.Errno(rc)
	if errno == syscall.ERROR_FILE_NOT_FOUND {
		return nil
	}
	return fmt.Errorf("delete HKCU\\Environment %s: %w", name, errno)
}

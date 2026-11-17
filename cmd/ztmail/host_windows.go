package main

import (
	"fmt"
	"syscall"
	"unsafe"
)

const (
	computerNameBufferCapacity    = 1024
	computerNameDNSDomain         = 2
	computerNameDNSFullyQualified = 3
)

func computerName(format uintptr) (string, error) {
	proc := syscall.NewLazyDLL("kernel32.dll").NewProc("GetComputerNameExW")
	// A DNS name is at most 253 characters; the larger buffer also accommodates Windows limits.
	buf := make([]uint16, computerNameBufferCapacity)
	n := uint32(computerNameBufferCapacity)
	// #nosec G103 -- GetComputerNameExW requires pointers to the live UTF-16 buffer and DWORD length.
	ok, _, err := proc.Call(format, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n)))
	if ok == 0 {
		return "", fmt.Errorf("GetComputerNameExW: %w", err)
	}
	return syscall.UTF16ToString(buf[:n]), nil
}

func platformHostname() (string, error) { return computerName(computerNameDNSFullyQualified) }
func platformDomain() (string, error)   { return computerName(computerNameDNSDomain) }

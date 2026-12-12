//go:build windows
// +build windows

package main

import (
	"fmt"
	"strings"
	"sync"
	"syscall"
	"unsafe"
)

// Beacon API stubs — replace BeaconXxx functions that BOFs call.
// Output is captured to an in-process buffer instead of transmitted to a C2.

var (
	beaconOutputMu  sync.Mutex
	beaconOutputBuf strings.Builder
)

func initBeaconOutput() {
	beaconOutputMu.Lock()
	beaconOutputBuf.Reset()
	beaconOutputMu.Unlock()
}

func drainBeaconOutput() string {
	beaconOutputMu.Lock()
	defer beaconOutputMu.Unlock()
	s := beaconOutputBuf.String()
	beaconOutputBuf.Reset()
	return s
}

func beaconPrintf(fmtPtr *byte) {
	beaconOutputMu.Lock()
	defer beaconOutputMu.Unlock()
	if fmtPtr != nil {
		beaconOutputBuf.WriteString(cString(fmtPtr))
	}
}

func beaconOutput(data *byte, dataLen int) {
	beaconOutputMu.Lock()
	defer beaconOutputMu.Unlock()
	if data != nil && dataLen > 0 {
		slice := (*[1 << 30]byte)(unsafe.Pointer(data))[:dataLen:dataLen]
		beaconOutputBuf.Write(slice)
	}
}

func beaconDataParse(parser *[4]uintptr, buffer *byte, size int) {
	if parser == nil || buffer == nil {
		return
	}
	base := uintptr(unsafe.Pointer(buffer))
	parser[0] = base
	parser[1] = base
	parser[2] = base + uintptr(size)
	parser[3] = uintptr(size)
}

func beaconDataInt(parser *[4]uintptr) int32 {
	if parser == nil || parser[1]+4 > parser[2] {
		return 0
	}
	v := *(*int32)(unsafe.Pointer(parser[1]))
	parser[1] += 4
	return v
}

func beaconDataShort(parser *[4]uintptr) int16 {
	if parser == nil || parser[1]+2 > parser[2] {
		return 0
	}
	v := *(*int16)(unsafe.Pointer(parser[1]))
	parser[1] += 2
	return v
}

func beaconDataLength(parser *[4]uintptr) int {
	if parser == nil {
		return 0
	}
	return int(parser[3])
}

func beaconDataExtract(parser *[4]uintptr, sizeOut *int32) *byte {
	if parser == nil || parser[1]+4 > parser[2] {
		return nil
	}
	sz := *(*int32)(unsafe.Pointer(parser[1]))
	parser[1] += 4
	if parser[1]+uintptr(sz) > parser[2] {
		return nil
	}
	data := (*byte)(unsafe.Pointer(parser[1]))
	parser[1] += uintptr(sz)
	if sizeOut != nil {
		*sizeOut = sz
	}
	return data
}

func cString(ptr *byte) string {
	if ptr == nil {
		return ""
	}
	var sb strings.Builder
	for p := uintptr(unsafe.Pointer(ptr)); ; p++ {
		b := *(*byte)(unsafe.Pointer(p))
		if b == 0 {
			break
		}
		sb.WriteByte(b)
	}
	return sb.String()
}

// buildBeaconAPI returns Beacon API function pointers to inject into BOF symbol resolution.
// syscall.NewCallback creates stdcall-compatible function pointers on Windows.
func buildBeaconAPI() map[string]uintptr {
	// BeaconOutput(type int, data *byte, len int)
	cbOutput := syscall.NewCallback(func(callType, dataPtr, length uintptr) uintptr {
		beaconOutput((*byte)(unsafe.Pointer(dataPtr)), int(length))
		return 0
	})

	// BeaconPrintf(fmt *byte, ...)
	cbPrintf := syscall.NewCallback(func(fmtPtr, _ uintptr) uintptr {
		if fmtPtr != 0 {
			beaconPrintf((*byte)(unsafe.Pointer(fmtPtr)))
		}
		return 0
	})

	// BeaconDataParse(parser *DataParser, buffer *byte, size int)
	cbDataParse := syscall.NewCallback(func(parserPtr, bufPtr, size uintptr) uintptr {
		beaconDataParse((*[4]uintptr)(unsafe.Pointer(parserPtr)), (*byte)(unsafe.Pointer(bufPtr)), int(size))
		return 0
	})

	// BeaconDataInt(parser *DataParser) int
	cbDataInt := syscall.NewCallback(func(parserPtr, _ uintptr) uintptr {
		return uintptr(beaconDataInt((*[4]uintptr)(unsafe.Pointer(parserPtr))))
	})

	// BeaconDataShort(parser *DataParser) short
	cbDataShort := syscall.NewCallback(func(parserPtr, _ uintptr) uintptr {
		return uintptr(beaconDataShort((*[4]uintptr)(unsafe.Pointer(parserPtr))))
	})

	// BeaconDataLength(parser *DataParser) int
	cbDataLength := syscall.NewCallback(func(parserPtr, _ uintptr) uintptr {
		return uintptr(beaconDataLength((*[4]uintptr)(unsafe.Pointer(parserPtr))))
	})

	// BeaconDataExtract(parser *DataParser, size *int) *byte
	cbDataExtract := syscall.NewCallback(func(parserPtr, sizePtr uintptr) uintptr {
		return uintptr(unsafe.Pointer(
			beaconDataExtract((*[4]uintptr)(unsafe.Pointer(parserPtr)), (*int32)(unsafe.Pointer(sizePtr))),
		))
	})

	// BeaconIsAdmin() bool
	cbIsAdmin := syscall.NewCallback(func(_ uintptr) uintptr {
		return 0 // simplified
	})

	// BeaconGetSpawnTo(x86 bool, path *byte, pathLen int) bool
	cbGetSpawnTo := syscall.NewCallback(func(x86, pathPtr, pathLen uintptr) uintptr {
		const spawnPath = `C:\Windows\System32\rundll32.exe`
		if pathPtr != 0 && int(pathLen) >= len(spawnPath)+1 {
			copy((*[512]byte)(unsafe.Pointer(pathPtr))[:], append([]byte(spawnPath), 0))
			return 1
		}
		return 0
	})

	// BeaconInjectProcess / SpawnTemporaryProcess / CleanupProcess — stubs
	cbNoop2 := syscall.NewCallback(func(a, b uintptr) uintptr { return 0 })
	cbNoop3 := syscall.NewCallback(func(a, b, c uintptr) uintptr { return 0 })

	// BeaconCleanupProcess(bi *byte)
	cbCleanup := syscall.NewCallback(func(a, _ uintptr) uintptr { return 0 })

	// BeaconFormatAlloc/BeaconFormatFree/BeaconFormatAppend/BeaconFormatPrintf/BeaconFormatToOutput
	// Simplified: treat format buffer as our output buf directly
	cbFormatAlloc := syscall.NewCallback(func(fmtPtr, size uintptr) uintptr { return fmtPtr })
	cbFormatFree := syscall.NewCallback(func(fmtPtr, _ uintptr) uintptr { return 0 })
	cbFormatAppend := syscall.NewCallback(func(fmtPtr, dataPtr, length uintptr) uintptr {
		beaconOutput((*byte)(unsafe.Pointer(dataPtr)), int(length))
		return 0
	})
	cbFormatPrintf := syscall.NewCallback(func(fmtPtr, strPtr uintptr) uintptr {
		if strPtr != 0 {
			beaconPrintf((*byte)(unsafe.Pointer(strPtr)))
		}
		return 0
	})
	cbFormatToOutput := syscall.NewCallback(func(callType, fmtPtr uintptr) uintptr { return 0 })
	cbFormatReset := syscall.NewCallback(func(fmtPtr, _ uintptr) uintptr { return 0 })

	// BeaconUseToken / BeaconRevertToken
	cbUseToken := syscall.NewCallback(func(tok, _ uintptr) uintptr { return 1 })
	cbRevertToken := syscall.NewCallback(func(_, _ uintptr) uintptr { return 0 })

	_ = fmt.Sprintf // ensure fmt imported
	_ = cbNoop2
	_ = cbNoop3

	return map[string]uintptr{
		"BeaconOutput":                cbOutput,
		"BeaconPrintf":                cbPrintf,
		"BeaconDataParse":             cbDataParse,
		"BeaconDataInt":               cbDataInt,
		"BeaconDataShort":             cbDataShort,
		"BeaconDataLength":            cbDataLength,
		"BeaconDataExtract":           cbDataExtract,
		"BeaconIsAdmin":               cbIsAdmin,
		"BeaconGetSpawnTo":            cbGetSpawnTo,
		"BeaconInjectProcess":         cbNoop3,
		"BeaconSpawnTemporaryProcess": cbNoop3,
		"BeaconCleanupProcess":        cbCleanup,
		"BeaconFormatAlloc":           cbFormatAlloc,
		"BeaconFormatFree":            cbFormatFree,
		"BeaconFormatAppend":          cbFormatAppend,
		"BeaconFormatPrintf":          cbFormatPrintf,
		"BeaconFormatToOutput":        cbFormatToOutput,
		"BeaconFormatReset":           cbFormatReset,
		"BeaconUseToken":              cbUseToken,
		"BeaconRevertToken":           cbRevertToken,
	}
}

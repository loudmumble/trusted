//go:build windows
// +build windows

package main

import (
	"encoding/binary"
	"fmt"
	"strings"
	"syscall"
	"unsafe"
)

// COFF / BOF Loader — parses a Windows COFF object file (.o) and executes the
// named entry-point symbol in-process. Resolves:
//   - BeaconAPI symbols → our built-in beacon.go stubs
//   - __imp_ prefixed imports → LoadLibrary + GetProcAddress
//   - Internal symbols → mapped section addresses

// COFF machine types
const (
	IMAGE_FILE_MACHINE_AMD64 = 0x8664
	IMAGE_FILE_MACHINE_I386  = 0x014C
)

// Section characteristics
const (
	IMAGE_SCN_MEM_EXECUTE = 0x20000000
	IMAGE_SCN_MEM_READ    = 0x40000000
	IMAGE_SCN_MEM_WRITE   = 0x80000000
	IMAGE_SCN_CNT_CODE    = 0x00000020
)

// Relocation types for AMD64
const (
	IMAGE_REL_AMD64_ADDR64   = 0x0001
	IMAGE_REL_AMD64_ADDR32   = 0x0002
	IMAGE_REL_AMD64_ADDR32NB = 0x0003
	IMAGE_REL_AMD64_REL32    = 0x0004
)

// CoffHeader is the 20-byte COFF file header.
type CoffHeader struct {
	Machine              uint16
	NumberOfSections     uint16
	TimeDateStamp        uint32
	PointerToSymbolTable uint32
	NumberOfSymbols      uint32
	SizeOfOptionalHeader uint16
	Characteristics      uint16
}

// CoffSection is one 40-byte COFF section header.
type CoffSection struct {
	Name                 [8]byte
	VirtualSize          uint32
	VirtualAddress       uint32
	SizeOfRawData        uint32
	PointerToRawData     uint32
	PointerToRelocations uint32
	PointerToLinenumbers uint32
	NumberOfRelocations  uint16
	NumberOfLinenumbers  uint16
	Characteristics      uint32
}

// CoffReloc is one 10-byte COFF relocation record.
type CoffReloc struct {
	VirtualAddress   uint32
	SymbolTableIndex uint32
	Type             uint16
}

// CoffSymbol is one 18-byte COFF symbol table entry.
type CoffSymbol struct {
	Name             [8]byte
	Value            uint32
	SectionNumber    int16
	Type             uint16
	StorageClass     byte
	NumberOfAuxSymbols byte
}

// loadedSection holds a mapped section and its base address.
type loadedSection struct {
	mem  []byte
	addr uintptr
	size int
}

// executeBOF loads a COFF object file and calls the named entry point.
// args is the packed argument buffer (or nil for no args).
// Returns captured beacon output and any error.
func executeBOF(data []byte, entryName string, args []byte) (string, error) {
	if len(data) < 20 {
		return "", fmt.Errorf("COFF too small")
	}

	// Parse COFF header
	hdr := CoffHeader{}
	hdr.Machine = binary.LittleEndian.Uint16(data[0:2])
	hdr.NumberOfSections = binary.LittleEndian.Uint16(data[2:4])
	hdr.TimeDateStamp = binary.LittleEndian.Uint32(data[4:8])
	hdr.PointerToSymbolTable = binary.LittleEndian.Uint32(data[8:12])
	hdr.NumberOfSymbols = binary.LittleEndian.Uint32(data[12:16])
	hdr.SizeOfOptionalHeader = binary.LittleEndian.Uint16(data[16:18])
	hdr.Characteristics = binary.LittleEndian.Uint16(data[18:20])

	if hdr.Machine != IMAGE_FILE_MACHINE_AMD64 && hdr.Machine != IMAGE_FILE_MACHINE_I386 {
		return "", fmt.Errorf("unsupported COFF machine type 0x%04X", hdr.Machine)
	}

	// Parse string table (follows symbol table)
	strTabOffset := int(hdr.PointerToSymbolTable) + int(hdr.NumberOfSymbols)*18
	var strTab []byte
	if strTabOffset < len(data) {
		strTabSize := int(binary.LittleEndian.Uint32(data[strTabOffset:]))
		if strTabOffset+strTabSize <= len(data) {
			strTab = data[strTabOffset : strTabOffset+strTabSize]
		}
	}

	// Parse section headers (start after file header + optional header)
	sectionOffset := 20 + int(hdr.SizeOfOptionalHeader)
	sections := make([]CoffSection, hdr.NumberOfSections)
	for i := range sections {
		off := sectionOffset + i*40
		if off+40 > len(data) {
			return "", fmt.Errorf("section header %d out of bounds", i)
		}
		s := &sections[i]
		copy(s.Name[:], data[off:off+8])
		s.VirtualSize = binary.LittleEndian.Uint32(data[off+8:])
		s.VirtualAddress = binary.LittleEndian.Uint32(data[off+12:])
		s.SizeOfRawData = binary.LittleEndian.Uint32(data[off+16:])
		s.PointerToRawData = binary.LittleEndian.Uint32(data[off+20:])
		s.PointerToRelocations = binary.LittleEndian.Uint32(data[off+24:])
		s.NumberOfRelocations = binary.LittleEndian.Uint16(data[off+32:])
		s.Characteristics = binary.LittleEndian.Uint32(data[off+36:])
	}

	// Allocate executable memory for each section
	loaded := make([]loadedSection, len(sections))
	for i, sec := range sections {
		size := int(sec.SizeOfRawData)
		if size == 0 {
			size = int(sec.VirtualSize)
		}
		if size == 0 {
			continue
		}

		// VirtualAlloc: MEM_COMMIT|MEM_RESERVE = 0x3000, PAGE_EXECUTE_READWRITE = 0x40
		addr, err := virtualAlloc(uintptr(size), 0x3000, 0x40)
		if err != nil {
			return "", fmt.Errorf("VirtualAlloc section %d: %w", i, err)
		}

		// Copy raw data
		if sec.PointerToRawData > 0 && int(sec.PointerToRawData)+size <= len(data) {
			copy((*[1 << 30]byte)(unsafe.Pointer(addr))[:size], data[sec.PointerToRawData:])
		}
		loaded[i] = loadedSection{
			addr: addr,
			size: size,
		}
	}

	// Parse symbol table
	symbols := make([]CoffSymbol, hdr.NumberOfSymbols)
	for i := range symbols {
		off := int(hdr.PointerToSymbolTable) + i*18
		if off+18 > len(data) {
			break
		}
		sym := &symbols[i]
		copy(sym.Name[:], data[off:off+8])
		sym.Value = binary.LittleEndian.Uint32(data[off+8:])
		sym.SectionNumber = int16(binary.LittleEndian.Uint16(data[off+12:]))
		sym.Type = binary.LittleEndian.Uint16(data[off+14:])
		sym.StorageClass = data[off+16]
		sym.NumberOfAuxSymbols = data[off+17]
		// Skip auxiliary symbols
		if sym.NumberOfAuxSymbols > 0 {
			i += int(sym.NumberOfAuxSymbols)
		}
	}

	// Build symbol address map
	symAddrs := make(map[string]uintptr)
	for _, sym := range symbols {
		name := coffSymName(sym.Name, strTab)
		if name == "" || sym.SectionNumber <= 0 {
			continue
		}
		secIdx := int(sym.SectionNumber) - 1
		if secIdx >= len(loaded) || loaded[secIdx].addr == 0 {
			continue
		}
		symAddrs[name] = loaded[secIdx].addr + uintptr(sym.Value)
	}

	// Resolve __imp_ external symbols (Windows API calls)
	externalAddrs := make(map[string]uintptr)
	for name := range symAddrs {
		if strings.HasPrefix(name, "__imp_") {
			continue
		}
	}
	for _, sym := range symbols {
		name := coffSymName(sym.Name, strTab)
		if !strings.HasPrefix(name, "__imp_") {
			continue
		}
		apiName := strings.TrimPrefix(name, "__imp_")
		addr := resolveAPI(apiName)
		if addr == 0 {
			fmt.Printf("[!] Could not resolve: %s\n", apiName)
		}
		externalAddrs[name] = addr
	}

	// Build Beacon API function table
	beaconAPI := buildBeaconAPI()
	for k, v := range beaconAPI {
		symAddrs["__imp_"+k] = v
		symAddrs[k] = v
	}
	for k, v := range externalAddrs {
		symAddrs[k] = v
	}

	// Apply relocations
	for i, sec := range sections {
		if sec.NumberOfRelocations == 0 || loaded[i].addr == 0 {
			continue
		}
		relocBase := int(sec.PointerToRelocations)
		for j := 0; j < int(sec.NumberOfRelocations); j++ {
			off := relocBase + j*10
			if off+10 > len(data) {
				break
			}
			rel := CoffReloc{
				VirtualAddress:   binary.LittleEndian.Uint32(data[off:]),
				SymbolTableIndex: binary.LittleEndian.Uint32(data[off+4:]),
				Type:             binary.LittleEndian.Uint16(data[off+8:]),
			}
			if int(rel.SymbolTableIndex) >= len(symbols) {
				continue
			}
			sym := symbols[rel.SymbolTableIndex]
			symName := coffSymName(sym.Name, strTab)

			// Compute the target address for this symbol
			var targetAddr uintptr
			if addr, ok := symAddrs[symName]; ok {
				targetAddr = addr
			} else if sym.SectionNumber > 0 {
				secIdx := int(sym.SectionNumber) - 1
				if secIdx < len(loaded) {
					targetAddr = loaded[secIdx].addr + uintptr(sym.Value)
				}
			}

			// Patch the relocation site
			site := loaded[i].addr + uintptr(rel.VirtualAddress)
			if err := applyRelocation(rel.Type, site, targetAddr); err != nil {
				fmt.Printf("[!] Reloc warning: %v\n", err)
			}
		}
	}

	// Find entry point
	entryAddr, ok := symAddrs[entryName]
	if !ok {
		// Try with leading underscore (x86 cdecl)
		entryAddr, ok = symAddrs["_"+entryName]
	}
	if !ok {
		return "", fmt.Errorf("entry point %q not found in symbol table", entryName)
	}

	// Set all sections to PAGE_EXECUTE_READ before calling
	for i, lsec := range loaded {
		if lsec.addr == 0 {
			continue
		}
		prot := uint32(0x20) // PAGE_EXECUTE_READ
		if sections[i].Characteristics&IMAGE_SCN_MEM_WRITE != 0 {
			prot = 0x40 // PAGE_EXECUTE_READWRITE (for writable data sections)
		}
		var oldProt uint32
		virtualProtect(lsec.addr, uintptr(lsec.size), prot, &oldProt)
	}

	// Execute the BOF
	// The standard BOF calling convention:
	//   void go(char* args, int alen);
	// where args is the packed argument buffer.
	initBeaconOutput()

	var argPtr uintptr
	var argLen uint32
	if len(args) > 0 {
		argPtr = uintptr(unsafe.Pointer(&args[0]))
		argLen = uint32(len(args))
	}

	callBOFEntry(entryAddr, argPtr, argLen)

	output := drainBeaconOutput()
	return output, nil
}

func coffSymName(name [8]byte, strTab []byte) string {
	// If first 4 bytes are zero, next 4 bytes are an offset into the string table
	if name[0] == 0 && name[1] == 0 && name[2] == 0 && name[3] == 0 {
		off := int(binary.LittleEndian.Uint32(name[4:8]))
		if strTab != nil && off < len(strTab) {
			end := off
			for end < len(strTab) && strTab[end] != 0 {
				end++
			}
			return string(strTab[off:end])
		}
		return ""
	}
	// Inline name: null-padded 8-byte field
	end := 0
	for end < 8 && name[end] != 0 {
		end++
	}
	return string(name[:end])
}

func applyRelocation(relType uint16, site, target uintptr) error {
	switch relType {
	case IMAGE_REL_AMD64_ADDR64:
		// Absolute 64-bit address
		*(*uint64)(unsafe.Pointer(site)) = uint64(target)
	case IMAGE_REL_AMD64_ADDR32:
		// Absolute 32-bit truncated
		*(*uint32)(unsafe.Pointer(site)) = uint32(target)
	case IMAGE_REL_AMD64_REL32, IMAGE_REL_AMD64_ADDR32NB:
		// PC-relative 32-bit offset
		delta := int64(target) - int64(site) - 4
		if delta < -0x80000000 || delta > 0x7fffffff {
			return fmt.Errorf("REL32 out of range: delta=%d", delta)
		}
		*(*int32)(unsafe.Pointer(site)) = int32(delta)
	}
	return nil
}

// Windows syscall helpers (no CGO — pure syscall package)

var (
	modKernel32       = syscall.NewLazyDLL("kernel32.dll")
	procVirtualAlloc  = modKernel32.NewProc("VirtualAlloc")
	procVirtualProtect = modKernel32.NewProc("VirtualProtect")
	procFlushIC       = modKernel32.NewProc("FlushInstructionCache")
	procLoadLibrary   = modKernel32.NewProc("LoadLibraryA")
	procGetProcAddr   = modKernel32.NewProc("GetProcAddress")
)

func virtualAlloc(size, allocType, protect uintptr) (uintptr, error) {
	r, _, err := procVirtualAlloc.Call(0, size, allocType, protect)
	if r == 0 {
		return 0, err
	}
	return r, nil
}

func virtualProtect(addr, size uintptr, protect uint32, oldProtect *uint32) {
	procVirtualProtect.Call(addr, size, uintptr(protect), uintptr(unsafe.Pointer(oldProtect)))
}

func loadLibrary(name string) uintptr {
	ptr, _ := syscall.BytePtrFromString(name)
	r, _, _ := procLoadLibrary.Call(uintptr(unsafe.Pointer(ptr)))
	return r
}

func getProcAddress(module uintptr, name string) uintptr {
	ptr, _ := syscall.BytePtrFromString(name)
	r, _, _ := procGetProcAddr.Call(module, uintptr(unsafe.Pointer(ptr)))
	return r
}

// resolveAPI resolves a Windows API function of the form "Module$Function"
// or just "Function" (searched in common DLLs).
func resolveAPI(name string) uintptr {
	if idx := strings.IndexByte(name, '$'); idx >= 0 {
		dll := name[:idx] + ".dll"
		fn := name[idx+1:]
		mod := loadLibrary(dll)
		if mod == 0 {
			return 0
		}
		return getProcAddress(mod, fn)
	}

	// Search common DLLs
	for _, dll := range []string{"kernel32.dll", "ntdll.dll", "advapi32.dll", "user32.dll", "ws2_32.dll", "ole32.dll"} {
		mod := loadLibrary(dll)
		if mod == 0 {
			continue
		}
		if addr := getProcAddress(mod, name); addr != 0 {
			return addr
		}
	}
	return 0
}

// callBOFEntry invokes the BOF entry point with the standard BOF calling convention.
// This uses an assembly trampoline to avoid cgo.
// Signature: void go(char* args, int alen)
func callBOFEntry(addr, argPtr uintptr, argLen uint32) {
	// Use syscall to call the function pointer directly (works on amd64 Windows)
	syscall.Syscall(addr, 2, argPtr, uintptr(argLen), 0)
}

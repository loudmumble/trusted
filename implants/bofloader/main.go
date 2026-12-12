//go:build windows
// +build windows

// bofloader is a standalone Windows implant that loads and executes Beacon Object Files (BOFs).
// BOFs are COFF object files (.o) compiled for Windows with a "go" entry point
// (renamed to avoid Go keyword conflict — typically the exported symbol is "go").
//
// Build: GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -o bofloader.exe ./implants/bofloader
package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"os"
	"strings"
)

func main() {
	bofPath := flag.String("bof", "", "Path to BOF (.o) file")
	argsStr := flag.String("args", "", "BOF arguments (packed as 'type:value type:value ...')")
	entryName := flag.String("entry", "go", "BOF entry point symbol name (default: go)")
	verbose := flag.Bool("v", false, "Verbose output")
	flag.Parse()

	if *bofPath == "" {
		fmt.Fprintln(os.Stderr, "Usage: bofloader -bof <file.o> [-args 'str:hello int:42 short:7']")
		os.Exit(1)
	}

	data, err := os.ReadFile(*bofPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error reading BOF: %v\n", err)
		os.Exit(1)
	}

	args, err := packArgs(*argsStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error packing args: %v\n", err)
		os.Exit(1)
	}

	if *verbose {
		fmt.Printf("[*] Loading BOF: %s (%d bytes)\n", *bofPath, len(data))
		fmt.Printf("[*] Entry point: %s\n", *entryName)
		fmt.Printf("[*] Args: %d bytes\n", len(args))
	}

	result, err := executeBOF(data, *entryName, args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "BOF execution error: %v\n", err)
		os.Exit(1)
	}
	if result != "" {
		fmt.Print(result)
	}
}

// packArgs packs BOF arguments from a human-readable string.
// Format: "type:value type:value ..."
// Supported types: str, wstr, int, short, bin
//
// Example: "str:hello int:42 short:7 bin:deadbeef"
//
// The output format follows the standard BOF argument buffer convention:
//   - First 4 bytes: total length of the buffer
//   - Each arg: type(2) + length(4) + data(n)
func packArgs(s string) ([]byte, error) {
	if s == "" {
		return nil, nil
	}
	var payload []byte
	parts := strings.Fields(s)
	for _, part := range parts {
		colon := strings.IndexByte(part, ':')
		if colon < 0 {
			return nil, fmt.Errorf("invalid arg %q: expected type:value", part)
		}
		typ := strings.ToLower(part[:colon])
		val := part[colon+1:]

		switch typ {
		case "str":
			// Null-terminated ANSI string
			data := append([]byte(val), 0)
			payload = appendArg(payload, 0, data)
		case "wstr":
			// Null-terminated wide string
			runes := []rune(val)
			wdata := make([]byte, (len(runes)+1)*2)
			for i, r := range runes {
				binary.LittleEndian.PutUint16(wdata[i*2:], uint16(r))
			}
			payload = appendArg(payload, 1, wdata)
		case "int":
			var v int32
			fmt.Sscanf(val, "%d", &v)
			data := make([]byte, 4)
			binary.LittleEndian.PutUint32(data, uint32(v))
			payload = appendArg(payload, 2, data)
		case "short":
			var v int16
			fmt.Sscanf(val, "%d", &v)
			data := make([]byte, 2)
			binary.LittleEndian.PutUint16(data, uint16(v))
			payload = appendArg(payload, 3, data)
		case "bin", "hex":
			data, err := hexDecodeString(val)
			if err != nil {
				return nil, fmt.Errorf("invalid hex in arg %q: %w", part, err)
			}
			payload = appendArg(payload, 4, data)
		default:
			return nil, fmt.Errorf("unknown arg type %q (valid: str wstr int short bin)", typ)
		}
	}

	// Prepend total length as 4-byte LE uint32
	buf := make([]byte, 4+len(payload))
	binary.LittleEndian.PutUint32(buf[:4], uint32(len(payload)))
	copy(buf[4:], payload)
	return buf, nil
}

func appendArg(buf []byte, typ uint16, data []byte) []byte {
	hdr := make([]byte, 6)
	binary.LittleEndian.PutUint16(hdr[:2], typ)
	binary.LittleEndian.PutUint32(hdr[2:6], uint32(len(data)))
	buf = append(buf, hdr...)
	return append(buf, data...)
}

func hexDecodeString(s string) ([]byte, error) {
	if len(s)%2 != 0 {
		return nil, fmt.Errorf("odd hex length")
	}
	out := make([]byte, len(s)/2)
	for i := 0; i < len(s); i += 2 {
		hi := hexNibble(s[i])
		lo := hexNibble(s[i+1])
		if hi < 0 || lo < 0 {
			return nil, fmt.Errorf("invalid hex char at %d", i)
		}
		out[i/2] = byte(hi<<4 | lo)
	}
	return out, nil
}

func hexNibble(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

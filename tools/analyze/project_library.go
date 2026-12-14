package analyze

import (
	"debug/elf"
	"debug/macho"
	"fmt"
	"path"
	"regexp"
	"strings"
)

var cppRuntimeName = regexp.MustCompile(`^(vcruntime|msvcp)[0-9]+(_[0-9]+)?d?\.dll$`)

func libraryEvidence(module, source string) resultRow {
	lower := strings.ToLower(path.Base(strings.ReplaceAll(module, "\\", "/")))
	family := ""
	confidence := "unknown"
	switch {
	case lower == "msvcrt.dll" || lower == "ucrtbase.dll" || strings.HasPrefix(lower, "api-ms-win-crt-") && strings.HasSuffix(lower, ".dll"):
		family = "Microsoft C runtime"
	case cppRuntimeName.MatchString(lower):
		family = "Microsoft C++ runtime"
	case lower == "mscoree.dll" || lower == "coreclr.dll":
		family = ".NET"
	case lower == "kernel32.dll" || lower == "kernelbase.dll" || lower == "user32.dll" || lower == "ntdll.dll":
		family = "Windows system"
	case lower == "libc.so" || strings.HasPrefix(lower, "libc.so."):
		family = "C runtime"
	case strings.HasPrefix(lower, "libstdc++.so") || strings.HasPrefix(lower, "libc++."):
		family = "C++ runtime"
	case lower == "libsystem.b.dylib":
		family = "Apple system"
	}
	if family != "" {
		confidence = "declared name"
	}
	return resultRow{"module": module, "family": family, "evidence": source, "confidence": confidence, "review": family == ""}
}
func indexLibraries(bin *cgBinary, file string, put projectPut) error {
	modules := map[string]int{}
	source := "PE import descriptor"
	for _, imp := range bin.imports {
		modules[imp.dll]++
	}
	switch bin.format {
	case "ELF":
		f, err := elf.Open(file)
		if err != nil {
			return err
		}
		defer f.Close()
		names, err := f.ImportedLibraries()
		if err != nil {
			return err
		}
		for _, name := range names {
			modules[name] = 0
		}
		source = "ELF DT_NEEDED"
	case "Mach-O":
		f, err := macho.Open(file)
		if err != nil {
			return err
		}
		defer f.Close()
		names, err := f.ImportedLibraries()
		if err != nil {
			return err
		}
		for _, name := range names {
			modules[name] = 0
		}
		source = "Mach-O load command"
	}
	for name, n := range modules {
		row := libraryEvidence(name, source)
		if n != 0 {
			row["slots"] = n
		}
		if err := put("library", name, row); err != nil {
			return err
		}
	}
	for va, name := range bin.symbols {
		if !strings.HasPrefix(name, "runtime.") && !strings.HasPrefix(name, "__cxa_") && !strings.HasPrefix(name, "__scrt_") {
			continue
		}
		family := "Go runtime"
		if strings.HasPrefix(name, "__") {
			family = "C++ runtime"
		}
		key := fmt.Sprintf("symbol:%x", va)
		if err := put("library", key, resultRow{"va": fmt.Sprintf("%#x", va), "name": name, "family": family, "evidence": "symbol prefix", "confidence": "tentative", "review": true}); err != nil {
			return err
		}
	}
	return nil
}

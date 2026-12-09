package analyze

import (
	"path/filepath"
	"strings"
	"testing"
)

func dataflowText(t *testing.T, bin *cgBinary, filter *dataflowFilter) string {
	t.Helper()
	if filter == nil {
		filter = &dataflowFilter{}
	}
	traces, _, complete, _ := runDataflow(bin, filter, nil, 0)
	if !complete {
		t.Fatal("unexpected analysis budget exhaustion")
	}
	var lines []string
	for _, h := range traces {
		state := "confirmed"
		if h.possible {
			state = "possible"
		}
		lines = append(lines, h.kind+" ["+state+"] "+h.text)
	}
	return strings.Join(lines, "\n")
}

func wantLine(t *testing.T, text, want string) {
	t.Helper()
	if !strings.Contains(text, want) {
		t.Fatalf("missing %q in:\n%s", want, text)
	}
}

func TestDataflowFieldWriteFromArgument(t *testing.T) {
	code := []byte{
		0x89, 0x51, 0x18, // mov [rcx+0x18],edx
		0xC3,
	}
	bin := testSearchBinary(code, funcRange{begin: 0x1000, end: 0x1004})
	wantLine(t, dataflowText(t, bin, nil), "write [confirmed] write dword [arg1+0x18] = (u32)arg2")

	if got := dataflowText(t, bin, &dataflowFilter{hasDisp: true, disp: 0x10}); got != "" {
		t.Fatalf("displacement 0x10 should not match a write at +0x18:\n%s", got)
	}
	if got := dataflowText(t, bin, &dataflowFilter{hasDisp: true, disp: 0x18, roots: []string{"arg2"}}); got == "" {
		t.Fatal("displacement 0x18 + input arg2 should match")
	}
	if got := dataflowText(t, bin, &dataflowFilter{roots: []string{"arg3"}}); got != "" {
		t.Fatalf("input arg3 should not match:\n%s", got)
	}
	if got := dataflowText(t, bin, &dataflowFilter{roots: []string{"arg3", "arg2"}}); got == "" {
		t.Fatal("either of arg3, arg2 should match a write of arg2")
	}
}

func TestDataflowRegisterListParsing(t *testing.T) {
	bin := testSearchBinary(nil)
	f, err := parseDataflowFilter(AnalyzeInput{Register: "RCX, arg3,r9"}, bin)
	if err != nil || strings.Join(f.roots, ",") != "arg1,arg3,arg4" {
		t.Fatalf("roots %v err %v", f, err)
	}
	if f, err := parseDataflowFilter(AnalyzeInput{}, bin); err != nil || f.roots != nil {
		t.Fatalf("omitted register must keep every input: %v %v", f, err)
	}
	if _, err := parseDataflowFilter(AnalyzeInput{Register: "arg1,RBX"}, bin); err == nil || !strings.Contains(err.Error(), "rbx") {
		t.Fatalf("RBX is not an input on Windows x64: %v", err)
	}
}

func TestDataflowVirtualCallAndReturnedField(t *testing.T) {
	code := []byte{
		0x48, 0x83, 0xEC, 0x28, // sub rsp,0x28
		0x48, 0x89, 0xCB, // mov rbx,rcx
		0x48, 0x8B, 0x01, // mov rax,[rcx]
		0xFF, 0x50, 0x10, // call [rax+0x10]
		0x8B, 0x43, 0x10, // mov eax,[rbx+0x10]  (rbx survives the call)
		0x48, 0x83, 0xC4, 0x28, // add rsp,0x28
		0xC3,
	}
	bin := testSearchBinary(code, funcRange{begin: 0x1000, end: 0x1015})
	text := dataflowText(t, bin, nil)
	wantLine(t, text, "call [confirmed] call [[arg1]+0x10] (vtable slot 2)")
	wantLine(t, text, "return [confirmed] return dword [arg1+0x10]")
}

func TestDataflowPassesFieldToCallee(t *testing.T) {
	code := []byte{
		0x48, 0x83, 0xEC, 0x28, // sub rsp,0x28
		0x48, 0x8B, 0x49, 0x08, // mov rcx,[rcx+0x8]
		0xE8, 0x00, 0x00, 0x00, 0x00, // call next
		0x48, 0x83, 0xC4, 0x28, // add rsp,0x28
		0xC3,
	}
	bin := testSearchBinary(code, funcRange{begin: 0x1000, end: 0x1012})
	text := dataflowText(t, bin, nil)
	wantLine(t, text, "pass [confirmed] call 0x14000100d with arg1=[arg1+0x8]")
	if strings.Contains(text, "arg2=arg2") {
		t.Fatalf("an argument register still holding its entry value was listed:\n%s", text)
	}
}

func TestDataflowStaleArgumentsAreNotAPass(t *testing.T) {
	code := []byte{
		0x48, 0x83, 0xEC, 0x28, // sub rsp,0x28
		0xE8, 0x00, 0x00, 0x00, 0x00, // call next: every argument register still holds its entry value
		0x48, 0x83, 0xC4, 0x28, // add rsp,0x28
		0xC3,
	}
	bin := testSearchBinary(code, funcRange{begin: 0x1000, end: 0x100E})
	if got := dataflowText(t, bin, &dataflowFilter{kinds: map[string]bool{"pass": true}}); got != "" {
		t.Fatalf("unchanged entry registers reported as a pass:\n%s", got)
	}
}

func TestDataflowUnknownCalleeMarksStackArguments(t *testing.T) {
	code := []byte{
		0x48, 0x83, 0xEC, 0x38, // sub rsp,0x38
		0x48, 0x89, 0x54, 0x24, 0x20, // mov [rsp+0x20],rdx
		0x48, 0x8B, 0x01, // mov rax,[rcx]
		0xFF, 0x50, 0x08, // call [rax+0x8]: the callee's argument count is unknown
		0x48, 0x83, 0xC4, 0x38, // add rsp,0x38
		0xC3,
	}
	bin := testSearchBinary(code, funcRange{begin: 0x1000, end: 0x1014})
	wantLine(t, dataflowText(t, bin, nil), "call [[arg1]+0x8] (vtable slot 1) with arg5?=arg2")
}

func TestDataflowJmpWithFrameAllocatedPassesNoStack(t *testing.T) {
	code := []byte{
		0x48, 0x83, 0xEC, 0x28, // sub rsp,0x28
		0x48, 0x89, 0x54, 0x24, 0x30, // mov [rsp+0x30],rdx: the caller's area, not an argument
		0x48, 0x8B, 0x49, 0x08, // mov rcx,[rcx+0x8]
		0xE9, 0xEE, 0x00, 0x00, 0x00, // jmp 0x1100 with the frame still allocated
	}
	bin := testSearchBinary(code, funcRange{begin: 0x1000, end: 0x1012})
	text := dataflowText(t, bin, nil)
	wantLine(t, text, "with arg1=[arg1+0x8]")
	if strings.Contains(text, "arg6") {
		t.Fatalf("a jmp out of an allocated frame passed stack arguments:\n%s", text)
	}
}

func TestDataflowImportArgumentsFromSystemDLL(t *testing.T) {
	if systemDLLDir(0x8664) == "" {
		t.Skip("needs the Windows system directory")
	}
	u := importArgUse(filepath.Join(systemDLLDir(0x8664), "x.exe"), importRef{dll: "KERNEL32.dll", name: "CreateFileW"}, true, 0)
	if !u.regsKnown || !u.stackKnown || u.regs != 0xF || u.stack < 2 {
		t.Fatalf("CreateFileW argument use through kernel32 -> kernelbase: %+v", u)
	}
}

func TestDataflowRecursionWithUnchangedArgument(t *testing.T) {
	code := []byte{
		0x48, 0x83, 0xEC, 0x28, // sub rsp,0x28
		0x48, 0xFF, 0xC2, // inc rdx
		0xE8, 0xF4, 0xFF, 0xFF, 0xFF, // call 0x1000
		0x48, 0x83, 0xC4, 0x28, // add rsp,0x28
		0xC3,
	}
	bin := testSearchBinary(code, funcRange{begin: 0x1000, end: 0x1011})
	text := dataflowText(t, bin, nil)
	wantLine(t, text, "recursion [confirmed] calls itself with arg2=arg2+0x1; passes arg1, arg3, arg4 unchanged")
}

func TestDataflowStateAtAddress(t *testing.T) {
	code := []byte{
		0x48, 0x8B, 0x59, 0x20, // mov rbx,[rcx+0x20]
		0x48, 0x8B, 0x43, 0x08, // mov rax,[rbx+0x8]  <- at
		0xC3,
	}
	bin := testSearchBinary(code, funcRange{begin: 0x1000, end: 0x1009})
	_, d, _, _ := runDataflow(bin, &dataflowFilter{}, map[uint32]bool{0x1000: true}, 0x1004)
	var out strings.Builder
	writeDataflowState(&out, bin, d, 0x1004)
	text := out.String()
	wantLine(t, text, "RBX = [arg1+0x20]")
	wantLine(t, text, "RCX = arg1")
	wantLine(t, text, "operand [rbx+0x8]: address [arg1+0x20]+0x8 (holds [[arg1+0x20]+0x8])")
}

func TestDataflowMergeKeepsOnlyCommonOrigins(t *testing.T) {
	code := []byte{
		0x85, 0xD2, // test edx,edx
		0x74, 0x05, // jz +5
		0x48, 0x89, 0xC8, // mov rax,rcx
		0xEB, 0x03, // jmp +3
		0x4C, 0x89, 0xC0, // mov rax,r8
		0x48, 0x89, 0x50, 0x08, // mov [rax+0x8],rdx
		0xC3,
	}
	bin := testSearchBinary(code, funcRange{begin: 0x1000, end: 0x1011})
	text := dataflowText(t, bin, &dataflowFilter{kinds: map[string]bool{"write": true}})
	wantLine(t, text, "write [confirmed] write [rax+0x8] = arg2")
	if strings.Contains(text, "[confirmed] write [arg1+0x8]") || strings.Contains(text, "[confirmed] write [arg3+0x8]") {
		t.Fatalf("a path-dependent base was reported as confirmed:\n%s", text)
	}
}

func TestDataflowSysVArgumentNames(t *testing.T) {
	code := []byte{
		0x48, 0x89, 0x77, 0x08, // mov [rdi+0x8],rsi
		0xC3,
	}
	bin := testSearchBinary(code, funcRange{begin: 0x1000, end: 0x1005})
	bin.format = "ELF"
	wantLine(t, dataflowText(t, bin, nil), "write [arg1+0x8] = arg2")
}

func TestDataflowX86StackArgumentAndThiscall(t *testing.T) {
	code := []byte{
		0x55,       // push ebp
		0x8B, 0xEC, // mov ebp,esp
		0x8B, 0x45, 0x08, // mov eax,[ebp+0x8]
		0x89, 0x48, 0x04, // mov [eax+0x4],ecx
		0x5D, // pop ebp
		0xC3,
	}
	bin := testSearchBinary(code, funcRange{begin: 0x1000, end: 0x100B})
	bin.is64, bin.arch, bin.imageBase = false, "x86", 0x400000
	wantLine(t, dataflowText(t, bin, nil), "write [confirmed] write [arg1+0x4] = in_ecx")
}

func TestDataflowListsOnlyArgumentsTheCalleeReads(t *testing.T) {
	code := []byte{
		0x48, 0x83, 0xEC, 0x28, // sub rsp,0x28
		0x48, 0x89, 0xCA, // mov rdx,rcx
		0x48, 0x8B, 0x49, 0x08, // mov rcx,[rcx+0x8]
		0xE8, 0x10, 0x00, 0x00, 0x00, // call 0x1020
		0x48, 0x83, 0xC4, 0x28, // add rsp,0x28
		0xC3,
		0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
		0x8B, 0x01, // 0x1020: mov eax,[rcx] -- reads arg1 only
		0xC3,
	}
	bin := testSearchBinary(code, funcRange{begin: 0x1000, end: 0x1015}, funcRange{begin: 0x1020, end: 0x1023})
	text := dataflowText(t, bin, &dataflowFilter{kinds: map[string]bool{"pass": true}})
	wantLine(t, text, "pass [confirmed] call 0x140001020 with arg1=[arg1+0x8]")
	if strings.Contains(text, "arg2=") {
		t.Fatalf("listed an argument the callee never reads:\n%s", text)
	}
}

func TestDataflowX86CdeclArgumentCountFromStackCleanup(t *testing.T) {
	build := func(cleanup byte) *cgBinary {
		code := []byte{
			0xFF, 0x74, 0x24, 0x04, // push dword [esp+0x4]  (arg1)
			0x6A, 0x05, // push 5
			0xE8, 0x00, 0x00, 0x00, 0x00, // call next
			0x83, 0xC4, cleanup, // add esp,cleanup
			0xC3,
		}
		bin := testSearchBinary(code, funcRange{begin: 0x1000, end: 0x100F})
		bin.is64, bin.arch, bin.imageBase = false, "x86", 0x400000
		return bin
	}
	wantLine(t, dataflowText(t, build(8), nil), "pass [confirmed] call 0x40100b with arg1=0x5, arg2=arg1")
	if got := dataflowText(t, build(4), &dataflowFilter{kinds: map[string]bool{"pass": true}}); got != "" {
		t.Fatalf("add esp,4 means one argument; the second push is not passed:\n%s", got)
	}
}

func TestDataflowSavedRegistersAndGlobalsAreNotInputs(t *testing.T) {
	code := []byte{
		0x53,                   // push rbx
		0x48, 0x83, 0xEC, 0x20, // sub rsp,0x20
		0x48, 0x89, 0x5C, 0x24, 0x18, // mov [rsp+0x18],rbx  (would be a stack argument slot)
		0x48, 0x8B, 0x05, 0xF0, 0x0F, 0x00, 0x00, // mov rax,[rip+0xff0] (a writable global)
		0x48, 0x89, 0x58, 0x08, // mov [rax+0x8],rbx
		0xE8, 0x00, 0x00, 0x00, 0x00, // call next
		0x48, 0x83, 0xC4, 0x20, // add rsp,0x20
		0x5B, // pop rbx
		0xC3,
	}
	bin := testSearchBinary(code, funcRange{begin: 0x1000, end: 0x1020})
	if got := dataflowText(t, bin, nil); got != "" {
		t.Fatalf("saved registers or globals reported as inputs:\n%s", got)
	}
}

func TestDataflowCFGDispatchCallsRAX(t *testing.T) {
	code := []byte{
		0x48, 0x83, 0xEC, 0x28, // sub rsp,0x28
		0x48, 0x8B, 0x01, // mov rax,[rcx]
		0x48, 0x8B, 0x40, 0x18, // mov rax,[rax+0x18]
		0xFF, 0x15, 0xEF, 0x0F, 0x00, 0x00, // call [rip+0xfef] -> 0x140002000
		0x48, 0x83, 0xC4, 0x28, // add rsp,0x28
		0xC3,
	}
	bin := testSearchBinary(code, funcRange{begin: 0x1000, end: 0x1016})
	bin.guardSlot = 0x140002000
	wantLine(t, dataflowText(t, bin, nil), "call [confirmed] call [[arg1]+0x18] (CFG dispatch) (vtable slot 3)")
}

package analyze

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"golang.org/x/arch/x86/x86asm"
)

func TestInstructionSearchPagesAndGroupsAllMatches(t *testing.T) {
	bin := testSearchBinary(bytes.Repeat([]byte{0x90}, 1205),
		funcRange{begin: 0x1000, end: 0x12bc}, funcRange{begin: 0x12bc, end: 0x14b0})
	reached := newRVABits(bin.execSections)
	for rva := uint32(0x1000); rva < 0x14b0; rva++ {
		reached.set(rva)
	}
	spec := instructionSearchSpec{mnemonic: "NOP", matches: newRVABits(bin.execSections)}
	scanInstructions(bin, spec, reached, newRVABits(bin.execSections), 0)
	traces := []valueTraceHit{{rva: 0x1000, text: "synthetic tracing hit", possible: true}}
	render := func(input AnalyzeInput) string {
		t.Helper()
		text, err := renderInstructionSearch(input, spec, bin, reached, traces, true, true)
		if err != nil {
			t.Fatal(err)
		}
		return text
	}
	first := render(AnalyzeInput{MaxOutputChars: 256})
	if utf8.RuneCountInString(first) > 256 || !strings.Contains(first, "of 1206 matches") || !strings.Contains(first, "0x140001000:") {
		t.Fatalf("incorrect default ordering or page budget:\n%s", first)
	}
	_, continuation, ok := strings.Cut(first, "result_offset=")
	var offset int
	if _, err := fmt.Sscanf(continuation, "%d", &offset); !ok || err != nil || offset <= 0 {
		t.Fatalf("missing usable continuation:\n%s", first)
	}
	next := render(AnalyzeInput{MaxOutputChars: 256, ResultOffset: offset})
	nextAddress := fmt.Sprintf("0x%x:", bin.imageBase+uint64(0x1000+offset))
	if strings.Contains(first, nextAddress) || !strings.Contains(next, nextAddress) || strings.Contains(next, "0x140001000:") {
		t.Fatalf("overlapping or skipped results:\n%s\n%s", first, next)
	}
	tail := render(AnalyzeInput{ResultOffset: 1204})
	if !strings.Contains(tail, "[candidate] 0x1400014b4:") || !strings.Contains(tail, "[trace possible]") || strings.Contains(tail, "Continue with") {
		t.Fatalf("could not page past the old result limit:\n%s", tail)
	}
	grouped := render(AnalyzeInput{GroupByFunction: true})
	for _, want := range []string{"701 matches (700 direct, 1 trace", "500 matches (500 direct, 0 trace", "outside known functions: 5 matches"} {
		if !strings.Contains(grouped, want) {
			t.Fatalf("missing function summary %q:\n%s", want, grouped)
		}
	}
	if strings.Contains(grouped, "[confirmed]") {
		t.Fatalf("summary still contains instruction rows:\n%s", grouped)
	}
}

func testSearchBinary(code []byte, functions ...funcRange) *cgBinary {
	return &cgBinary{
		imageBase:    0x140000000,
		is64:         true,
		arch:         "x64",
		format:       "PE",
		symbols:      map[uint64]string{},
		execSections: []cgSection{{rva: 0x1000, data: code}},
		funcTable:    functions,
	}
}

func TestInstructionSearchFindsR9DImmediateAndClassifiesRecovery(t *testing.T) {
	// The first MOV is reachable from the known function start. The second is
	// outside every known function but still decodes at an executable-section
	// byte offset, exercising the exhaustive recovery lane.
	code := []byte{
		0x41, 0xB9, 0x27, 0x03, 0x00, 0x00, // mov r9d,0x327
		0xC3,
		0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
		0x41, 0xB9, 0x27, 0x03, 0x00, 0x00, // recovered candidate
	}
	bin := testSearchBinary(code, funcRange{begin: 0x1000, end: 0x1007})
	spec := instructionSearchSpec{mnemonic: "MOV", regFamily: 9, regWidth: 32, hasRegister: true, immediate: 0x327, hasImmediate: true}

	reachable, interiors, _, complete := analyzeInstructionFlows(bin, spec, false, 20)
	if !complete {
		t.Fatal("unexpected analysis budget exhaustion")
	}
	hits, total := exhaustiveInstructionMatches(bin, spec, reachable, interiors, 20)
	if total != 2 || len(hits) != 2 {
		t.Fatalf("hits=%d total=%d, want 2/2: %+v", len(hits), total, hits)
	}
	if hits[0].confidence != "confirmed" || hits[1].confidence != "candidate" {
		t.Fatalf("confidence = %q/%q, want confirmed/candidate", hits[0].confidence, hits[1].confidence)
	}
	if !strings.Contains(strings.ToLower(hits[0].text), "mov r9d, 0x327") {
		t.Fatalf("unexpected decoded instruction: %q", hits[0].text)
	}
}

func TestInstructionSearchDoesNotDecodeInsideConfirmedREXInstruction(t *testing.T) {
	code := []byte{0x41, 0xB9, 0x27, 0x03, 0x00, 0x00, 0xC3}
	bin := testSearchBinary(code, funcRange{begin: 0x1000, end: 0x1007})
	spec := instructionSearchSpec{immediate: 0x327, hasImmediate: true}
	reachable, interiors, _, _ := analyzeInstructionFlows(bin, spec, false, 20)

	hits, total := exhaustiveInstructionMatches(bin, spec, reachable, interiors, 20)
	if total != 1 || len(hits) != 1 || hits[0].rva != 0x1000 {
		t.Fatalf("REX instruction was duplicated by a mid-instruction decode: total=%d hits=%+v", total, hits)
	}
}

func TestInstructionSearchTracesComputedX64CallArgument(t *testing.T) {
	code := []byte{
		0x41, 0xB9, 0x00, 0x03, 0x00, 0x00, // mov r9d,0x300
		0x41, 0x83, 0xC1, 0x27, // add r9d,0x27
		0xE8, 0x00, 0x00, 0x00, 0x00, // call next instruction
		0xC3,
	}
	bin := testSearchBinary(code, funcRange{begin: 0x1000, end: 0x1010})
	spec := instructionSearchSpec{immediate: 0x327, hasImmediate: true}

	_, _, traces, complete := analyzeInstructionFlows(bin, spec, true, 20)
	if !complete {
		t.Fatal("unexpected analysis budget exhaustion")
	}
	joined := traceText(traces)
	if !strings.Contains(strings.ToUpper(joined), "ADD") || !strings.Contains(joined, "R9D=0x327") {
		t.Fatalf("computed producer missing from traces:\n%s", joined)
	}
	if !strings.Contains(joined, "arg4 R9/R9D=0x327") {
		t.Fatalf("x64 call argument link missing from traces:\n%s", joined)
	}
}

func TestInstructionSearchTracesSimpleStackRoundTrip(t *testing.T) {
	code := []byte{
		0x48, 0x83, 0xEC, 0x28, // sub rsp,0x28
		0xC7, 0x44, 0x24, 0x20, 0x27, 0x03, 0x00, 0x00, // mov [rsp+0x20],0x327
		0x44, 0x8B, 0x4C, 0x24, 0x20, // mov r9d,[rsp+0x20]
		0xE8, 0x00, 0x00, 0x00, 0x00,
		0x48, 0x83, 0xC4, 0x28, // add rsp,0x28
		0xC3,
	}
	bin := testSearchBinary(code, funcRange{begin: 0x1000, end: 0x101B})
	spec := instructionSearchSpec{immediate: 0x327, hasImmediate: true}

	_, _, traces, _ := analyzeInstructionFlows(bin, spec, true, 20)
	joined := traceText(traces)
	if !strings.Contains(joined, "arg4 R9/R9D=0x327") {
		t.Fatalf("stack round-trip did not reach R9 call argument:\n%s", joined)
	}
}

func TestInstructionSearchMergesBranchConstantsConservatively(t *testing.T) {
	code := []byte{
		0x85, 0xC0, // test eax,eax
		0x74, 0x08, // je alternate (offset 12)
		0x41, 0xB9, 0x00, 0x03, 0x00, 0x00, // mov r9d,0x300
		0xEB, 0x06, // jmp join (offset 18)
		0x41, 0xB9, 0x00, 0x04, 0x00, 0x00, // alternate: mov r9d,0x400
		0x41, 0x83, 0xC1, 0x27, // join: add r9d,0x27
		0xE8, 0x00, 0x00, 0x00, 0x00,
		0xC3,
	}
	bin := testSearchBinary(code, funcRange{begin: 0x1000, end: 0x101C})
	spec := instructionSearchSpec{immediate: 0x327, hasImmediate: true}

	_, _, traces, _ := analyzeInstructionFlows(bin, spec, true, 20)
	var foundPossible bool
	for _, hit := range traces {
		if strings.Contains(hit.text, "arg4 R9/R9D=0x327") && hit.possible {
			foundPossible = true
		}
	}
	if !foundPossible {
		t.Fatalf("branch alternatives were not preserved as a possible call value:\n%s", traceText(traces))
	}
}

func TestInstructionSearchSpecAcceptsIntelExtendedRegisterNames(t *testing.T) {
	spec, err := parseInstructionSearchSpec(AnalyzeInput{Mnemonic: "mov", Register: "r9d", Immediate: "0x327"})
	if err != nil {
		t.Fatal(err)
	}
	if spec.mnemonic != "MOV" || spec.regFamily != 9 || spec.regWidth != 32 || spec.immediate != 0x327 {
		t.Fatalf("unexpected parsed spec: %+v", spec)
	}
}

func TestInstructionSearchMatchesImmediateAcrossInstructionEncodings(t *testing.T) {
	tests := []struct {
		name string
		code []byte
	}{
		{"mov extended register", []byte{0x41, 0xB9, 0x27, 0x03, 0x00, 0x00}},
		{"mov sign-extended register", []byte{0x49, 0xC7, 0xC1, 0x27, 0x03, 0x00, 0x00}},
		{"mov stack slot", []byte{0xC7, 0x44, 0x24, 0x20, 0x27, 0x03, 0x00, 0x00}},
		{"push", []byte{0x68, 0x27, 0x03, 0x00, 0x00}},
	}
	spec := instructionSearchSpec{immediate: 0x327, hasImmediate: true}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inst, err := x86asm.Decode(tt.code, 64)
			if err != nil {
				t.Fatal(err)
			}
			if !instructionMatches(inst, spec) {
				t.Fatalf("immediate search did not match %s", x86asm.IntelSyntax(inst, 0x140001000, nil))
			}
		})
	}
}

func TestInstructionSearchTracesX86PushedArgument(t *testing.T) {
	code := []byte{
		0x68, 0x27, 0x03, 0x00, 0x00, // push 0x327
		0xE8, 0x00, 0x00, 0x00, 0x00,
		0x83, 0xC4, 0x04, // add esp,4
		0xC3,
	}
	bin := testSearchBinary(code, funcRange{begin: 0x1000, end: 0x100E})
	bin.is64, bin.arch = false, "x86"
	spec := instructionSearchSpec{immediate: 0x327, hasImmediate: true}

	_, _, traces, _ := analyzeInstructionFlows(bin, spec, true, 20)
	if joined := traceText(traces); !strings.Contains(joined, "stack arg1=0x327") {
		t.Fatalf("x86 pushed argument was not traced:\n%s", joined)
	}
}

func TestInstructionSearchTracesReadOnlyRIPRelativeConstant(t *testing.T) {
	code := []byte{
		0x44, 0x8B, 0x0D, 0xF9, 0x0F, 0x00, 0x00, // mov r9d,[rip+0xff9] -> RVA 0x2000
		0xE8, 0x00, 0x00, 0x00, 0x00,
		0xC3,
	}
	bin := testSearchBinary(code, funcRange{begin: 0x1000, end: 0x100D})
	bin.staticSections = []cgSection{{rva: 0x2000, data: []byte{0x27, 0x03, 0x00, 0x00}}}
	spec := instructionSearchSpec{immediate: 0x327, hasImmediate: true}

	_, _, traces, _ := analyzeInstructionFlows(bin, spec, true, 20)
	if joined := traceText(traces); !strings.Contains(joined, "arg4 R9/R9D=0x327") {
		t.Fatalf("read-only RIP-relative constant did not reach the call:\n%s", joined)
	}
}

func TestInstructionSearchUsesSysVX64ArgumentOrder(t *testing.T) {
	code := []byte{
		0xBF, 0x27, 0x03, 0x00, 0x00, // mov edi,0x327
		0xE8, 0x00, 0x00, 0x00, 0x00,
		0xC3,
	}
	bin := testSearchBinary(code, funcRange{begin: 0x1000, end: 0x100B})
	bin.format = "ELF"
	spec := instructionSearchSpec{immediate: 0x327, hasImmediate: true}

	_, _, traces, _ := analyzeInstructionFlows(bin, spec, true, 20)
	if joined := traceText(traces); !strings.Contains(joined, "arg1 RDI/EDI=0x327") {
		t.Fatalf("SysV x64 register order was not used:\n%s", joined)
	}
}

func TestInstructionSearchResolvesConstantRegisterCallTarget(t *testing.T) {
	code := []byte{
		0x41, 0xB9, 0x27, 0x03, 0x00, 0x00, // mov r9d,0x327
		0x48, 0xB8, 0x00, 0x20, 0x00, 0x40, 0x01, 0x00, 0x00, 0x00, // mov rax,0x140002000
		0xFF, 0xD0, // call rax
		0xC3,
	}
	bin := testSearchBinary(code, funcRange{begin: 0x1000, end: 0x1013})
	bin.symbols[0x140002000] = "DeviceApi"
	spec := instructionSearchSpec{immediate: 0x327, hasImmediate: true}

	_, _, traces, _ := analyzeInstructionFlows(bin, spec, true, 20)
	joined := traceText(traces)
	if !strings.Contains(joined, "0x140002000 DeviceApi (via RAX)") || !strings.Contains(joined, "arg4 R9/R9D=0x327") {
		t.Fatalf("constant register call target was not resolved:\n%s", joined)
	}
}

func TestInstructionSearchCallTargetFilterDefaultsToCalls(t *testing.T) {
	spec, err := parseInstructionSearchSpec(AnalyzeInput{Immediate: "0x327", CallTarget: "DeviceApi"})
	if err != nil {
		t.Fatal(err)
	}
	if spec.callTarget != "deviceapi" || spec.findings != "call" {
		t.Fatalf("unexpected filtered spec: %+v", spec)
	}

	code := []byte{
		0x41, 0xB9, 0x27, 0x03, 0x00, 0x00,
		0xE8, 0xF5, 0x0F, 0x00, 0x00, // call RVA 0x2000
		0x41, 0xB9, 0x27, 0x03, 0x00, 0x00,
		0xE8, 0xEA, 0x1F, 0x00, 0x00, // call RVA 0x3000
		0xC3,
	}
	bin := testSearchBinary(code, funcRange{begin: 0x1000, end: 0x1017})
	bin.symbols[bin.imageBase+0x2000] = "DeviceApi"
	bin.symbols[bin.imageBase+0x3000] = "OtherApi"
	_, _, traces, _ := analyzeInstructionFlows(bin, spec, true, 20)
	joined := traceText(traces)
	if !strings.Contains(joined, "DeviceApi") || strings.Contains(joined, "OtherApi") || strings.Contains(joined, "produced") {
		t.Fatalf("call target/result filtering failed:\n%s", joined)
	}
}

func TestInstructionSearchTracesExternalTailCall(t *testing.T) {
	code := []byte{
		0x41, 0xB9, 0x27, 0x03, 0x00, 0x00,
		0xE9, 0xF5, 0x0F, 0x00, 0x00, // jmp RVA 0x2000
	}
	bin := testSearchBinary(code, funcRange{begin: 0x1000, end: 0x100B})
	bin.symbols[bin.imageBase+0x2000] = "DeviceApi"
	spec := instructionSearchSpec{immediate: 0x327, hasImmediate: true, callTarget: "deviceapi", findings: "call"}

	_, _, traces, _ := analyzeInstructionFlows(bin, spec, true, 20)
	joined := traceText(traces)
	if !strings.Contains(joined, "tail-call") || !strings.Contains(joined, "DeviceApi") || !strings.Contains(joined, "arg4 R9/R9D=0x327") {
		t.Fatalf("external tail-call argument missing:\n%s", joined)
	}
}

func TestInstructionSearchTracksKnownCMOVAlternatives(t *testing.T) {
	code := []byte{
		0x41, 0xB9, 0x00, 0x03, 0x00, 0x00, // mov r9d,0x300
		0xB8, 0x27, 0x03, 0x00, 0x00, // mov eax,0x327
		0x85, 0xC9, // test ecx,ecx
		0x44, 0x0F, 0x45, 0xC8, // cmovne r9d,eax
		0xE8, 0x00, 0x00, 0x00, 0x00,
		0xC3,
	}
	bin := testSearchBinary(code, funcRange{begin: 0x1000, end: 0x1017})
	spec := instructionSearchSpec{immediate: 0x327, hasImmediate: true, findings: "all"}

	_, _, traces, _ := analyzeInstructionFlows(bin, spec, true, 20)
	var possibleCall bool
	for _, hit := range traces {
		if hit.kind == "call" && hit.possible && strings.Contains(hit.text, "arg4 R9/R9D=0x327") {
			possibleCall = true
		}
	}
	if !possibleCall {
		t.Fatalf("CMOV alternative did not reach call as possible:\n%s", traceText(traces))
	}
}

func TestInstructionSearchSysVCallClobbersRSIAndRDI(t *testing.T) {
	state := newAbstractState(true)
	state.regs[6] = constantValue(0x327)
	state.regs[7] = constantValue(0x327)
	bin := testSearchBinary(nil)
	bin.format = "ELF"
	clobberCallRegisters(&state, bin)
	if state.regs[6].kind != 0 || state.regs[7].kind != 0 {
		t.Fatalf("SysV caller-saved RSI/RDI survived a call: %+v %+v", state.regs[6], state.regs[7])
	}
}

func TestInstructionSearchRejectsInvalidFindingCombinations(t *testing.T) {
	if _, err := parseInstructionSearchSpec(AnalyzeInput{Mnemonic: "CALL", Findings: "call"}); err == nil {
		t.Fatal("findings=call without an immediate was accepted")
	}
	if _, err := parseInstructionSearchSpec(AnalyzeInput{Immediate: "1", Findings: "unknown"}); err == nil {
		t.Fatal("unknown findings mode was accepted")
	}
}

func TestInstructionSearchImmediateLeadingZeroIsDecimal(t *testing.T) {
	v, err := parseInstructionImmediate("0807")
	if err != nil || v != 807 {
		t.Fatalf("parseInstructionImmediate(0807) = %d, %v; want decimal 807", v, err)
	}
}

func TestInstructionSearchPEIntegration(t *testing.T) {
	if testing.Short() {
		t.Skip("whole executable-section integration scan")
	}
	result, err := opInstructionSearch(AnalyzeInput{
		FilePath:   testBinary,
		Mnemonic:   "RET",
		MaxResults: 5,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(result, "Direct instruction matches") || !strings.Contains(result, "[confirmed]") {
		t.Fatalf("unexpected integration output:\n%s", result)
	}
}

func traceText(hits []valueTraceHit) string {
	var lines []string
	for _, hit := range hits {
		lines = append(lines, hit.text)
	}
	return strings.Join(lines, "\n")
}

// A thiscall/stdcall callee pops its arguments (ret 4): the argument pushed
// for the first call must not be read again as an argument of the second.
func TestInstructionSearchX86CalleePurge(t *testing.T) {
	code := []byte{
		0x68, 0x27, 0x03, 0x00, 0x00, // push 0x327
		0xE8, 0x0B, 0x00, 0x00, 0x00, // call callee (pops 4)
		0x6A, 0x01, // push 1
		0xE8, 0x04, 0x00, 0x00, 0x00, // call callee
		0xC3,
		0xCC, 0xCC, 0xCC,
		0xC2, 0x04, 0x00, // callee: ret 4
	}
	bin := testSearchBinary(code, funcRange{begin: 0x1000, end: 0x1012}, funcRange{begin: 0x1015, end: 0x1018})
	bin.is64, bin.arch = false, "x86"
	spec := instructionSearchSpec{immediate: 0x327, hasImmediate: true}
	_, _, traces, _ := analyzeInstructionFlows(bin, spec, true, 20)
	if len(traces) != 1 || traces[0].rva != 0x1005 || !strings.Contains(traces[0].text, "arg1=0x327") {
		t.Fatalf("want arg1=0x327 at the first call only: %+v", traces)
	}
}

// A value a loop changes is possible, not confirmed: the finding taken on the
// first iteration does not hold once the loop head widens the register.
func TestInstructionSearchLoopValueIsPossible(t *testing.T) {
	code := []byte{
		0xB9, 0x08, 0x00, 0x00, 0x00, // mov ecx, 8
		0x83, 0xC1, 0x08, // loop: add ecx, 8
		0x83, 0xF9, 0x40, // cmp ecx, 0x40
		0x72, 0xF8, // jb loop
		0xC3,
	}
	bin := testSearchBinary(code, funcRange{begin: 0x1000, end: 0x100E})
	spec := instructionSearchSpec{immediate: 0x10, hasImmediate: true}
	_, _, traces, _ := analyzeInstructionFlows(bin, spec, true, 20)
	for _, h := range traces {
		if strings.Contains(h.text, "add ecx") && !h.possible {
			t.Fatalf("loop-carried value reported as confirmed: %+v", h)
		}
	}
}

func TestInstructionSearchDisplacementList(t *testing.T) {
	spec, err := parseInstructionSearchSpec(AnalyzeInput{Mnemonic: "mov", Displacement: "16, -0x8, 0x20"})
	if err != nil || !strings.Contains(formatInstructionFilter(spec), "displacement=0x10,-0x8,0x20") {
		t.Fatalf("filter %s, error %v", formatInstructionFilter(spec), err)
	}
	code := []byte{
		0x8b, 0x41, 0x10, 0x8b, 0x41, 0xf8, 0x8b, 0x41, 0x20,
		0x8b, 0x41, 0x21, 0x8b, 0x44, 0x24, 0x20, 0x01, 0x41, 0x10, 0xc3,
	}
	bin := testSearchBinary(code, funcRange{begin: 0x1000, end: 0x1000 + uint32(len(code))})
	reach, inter, _, _ := analyzeInstructionFlows(bin, spec, false, 20)
	hits, total := exhaustiveInstructionMatches(bin, spec, reach, inter, 20)
	if total != 3 || hits[0].rva != 0x1000 || hits[1].rva != 0x1003 || hits[2].rva != 0x1006 {
		t.Fatalf("hits %+v total %d", hits, total)
	}
	for _, s := range []string{"1,", "1,no", strings.Repeat("1,", 16) + "1"} {
		if _, err := parseInstructionSearchSpec(AnalyzeInput{Displacement: s}); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
}

func TestInstructionSearchDisplacement(t *testing.T) {
	code := []byte{
		0x8B, 0x81, 0x10, 0x04, 0x00, 0x00, // mov eax, [rcx+0x410]
		0x8B, 0x84, 0x24, 0x10, 0x04, 0x00, 0x00, // mov eax, [rsp+0x410] (a local)
		0xC3,
	}
	bin := testSearchBinary(code, funcRange{begin: 0x1000, end: 0x100E})
	spec := instructionSearchSpec{displacements: []int64{0x410}}
	reach, inter, _, _ := analyzeInstructionFlows(bin, spec, false, 20)
	hits, total := exhaustiveInstructionMatches(bin, spec, reach, inter, 20)
	if total != 1 || hits[0].rva != 0x1000 || hits[0].confidence != "confirmed" {
		t.Fatalf("displacement hits %+v total %d", hits, total)
	}
}

// Seeded tracing only walks functions that hold the value: one computing it
// from other constants is found with trace_scope=all only.
func TestInstructionSearchSeededScope(t *testing.T) {
	code := []byte{
		0xB8, 0xE8, 0x03, 0x00, 0x00, // f1: mov eax, 0x3e8
		0xC3,
		0xB8, 0xE0, 0x03, 0x00, 0x00, // f2: mov eax, 0x3e0
		0x83, 0xC0, 0x08, // add eax, 8
		0xC3,
	}
	bin := testSearchBinary(code, funcRange{begin: 0x1000, end: 0x1006}, funcRange{begin: 0x1006, end: 0x100F})
	spec := instructionSearchSpec{immediate: 0x3e8, hasImmediate: true}
	reach, inter, _ := analyzeInstructionReachability(bin)
	_, _, seeds := scanInstructions(bin, spec, reach, inter, 20)
	if !seeds[0x1000] || seeds[0x1006] {
		t.Fatalf("seeds %v", seeds)
	}
	seeded, _ := flowsFor(bin, spec, true, 20, seeds, reach, inter)
	all, _ := flowsFor(bin, spec, true, 20, nil, reach, inter)
	if len(seeded) != 1 || len(all) != 2 || !strings.Contains(traceText(all), "add eax, 0x8") {
		t.Fatalf("seeded %v\nall %v", seeded, all)
	}
}

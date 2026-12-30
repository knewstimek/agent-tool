package analyze

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"os/signal"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/knewstimek/gosleigh/pkg/decomp"
)

// DecompileAllArg is the CLI subcommand that decompiles every known
// function of a binary to a JSONL corpus. A whole binary takes minutes, too
// long for one MCP call, so it is a command an agent runs in the background
// (or a person runs directly) and then reads the file.
const DecompileAllArg = "decompile-all"

// corpusEntry is one line of the corpus file.
type corpusEntry struct {
	StageUS     map[string]int64     `json:"stage_us,omitempty"`
	Review      []string             `json:"review_reasons,omitempty"`
	Entry       string               `json:"entry"` // hex VA
	Name        string               `json:"name,omitempty"`
	C           string               `json:"c,omitempty"`
	Error       string               `json:"error,omitempty"`
	ErrorKind   string               `json:"error_kind,omitempty"`
	FailedStage string               `json:"failed_stage,omitempty"`
	Partial     *decomp.BuildPreview `json:"partial,omitempty"`
	Secs        float64              `json:"secs,omitempty"`
}

// RunDecompileAll is the decompile-all subcommand. It returns the exit code.
func RunDecompileAll(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet(DecompileAllArg, flag.ContinueOnError)
	fs.SetOutput(stderr)
	out := fs.String("o", "", "output JSONL file (default <binary>.decompiled.jsonl); an existing file is resumed and its failed entries retried")
	profile := fs.Bool("profile", false, "record per-stage microseconds and summarize worker time")
	jobs := fs.Int("j", analysisThreads(), "worker processes")
	perFunc := fs.Int("timeout", 30, "seconds allowed per function")
	pdbPath := fs.String("pdb", "", "PDB path, or none (PE only)")
	pdbForce := fs.Bool("pdb-force", false, "load -pdb even if its GUID does not match the image")
	il2cppScript := fs.String("il2cpp-signatures", "", "methodsigs.tsv, script.json, or global-metadata.dat (native v39 Windows x64; default auto-discover), or none")
	limit := fs.Int("limit", 0, "decompile at most this many functions (0 = all)")
	fs.Usage = func() {
		fmt.Fprintf(stderr, "usage: agent-tool %s [flags] <binary>\n\nDecompiles every known function of an x86/x64 PE/ELF binary to C, one JSON\nobject per line: {\"entry\",\"name\",\"c\"} or {\"entry\",\"error\"}. Rerunning\nresumes the file and retries the error entries (e.g. with a larger -timeout).\n\n", DecompileAllArg)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 || *jobs < 1 || *perFunc < 1 {
		fs.Usage()
		return 2
	}
	bin := fs.Arg(0)
	if *out == "" {
		*out = bin + ".decompiled.jsonl"
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	// List starts through the same bounded worker that will run the first
	// batch. Do not keep a second full program/metadata graph in the CLI parent.
	lines, failure := runDecompileWorker(ctx, decompileRequest{Path: bin, PDBPath: *pdbPath, PDBForce: *pdbForce, IL2CPPScript: *il2cppScript, ListStarts: true, MemLimitMB: decompileMemLimitMB}, time.Duration(max(60, *perFunc))*time.Second)
	var starts []uint64
	listed := false
	for _, line := range lines {
		switch line.Kind {
		case "fatal":
			failure = line.Error
		case "load":
			if line.PDB != "" {
				fmt.Fprintf(stderr, "pdb: %s\n", line.PDB)
			}
			if line.PDBNote != "" {
				fmt.Fprintf(stderr, "pdb: %s\n", line.PDBNote)
			}
			if line.IL2CPPNote != "" {
				fmt.Fprintf(stderr, "il2cpp: %s\n", line.IL2CPPNote)
			}
		case "starts":
			listed = true
			for _, s := range line.Starts {
				va, err := parseHexAddr(s)
				if err != nil {
					failure = "invalid function start from worker"
					break
				}
				starts = append(starts, va)
			}
		}
	}
	if failure != "" || !listed {
		if failure == "" {
			failure = "worker did not return function starts"
		}
		fmt.Fprintf(stderr, "error: %s\n", failure)
		if ctx.Err() != nil {
			return 130
		}
		return 1
	}

	done, retry, err := loadCorpus(*out)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	var todo []uint64
	for _, va := range starts {
		if !done[va] {
			todo = append(todo, va)
		}
	}
	if *limit > 0 && len(todo) > *limit {
		todo = todo[:*limit]
	}
	f, err := os.OpenFile(*out, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	defer f.Close()
	w := bufio.NewWriter(f)
	fmt.Fprintf(stderr, "%s: %d functions, %d already in %s, %d to go (%d failed before, retried), %d workers\n",
		bin, len(starts), len(done), *out, len(todo), retry, *jobs)

	var mu sync.Mutex
	written, failed := 0, 0
	counts := map[string]int{}
	stages := map[string]int64{}
	reviewed := 0
	write := func(e corpusEntry) {
		mu.Lock()
		defer mu.Unlock()
		line, _ := json.Marshal(e)
		w.Write(append(line, '\n'))
		written++
		for k, v := range e.StageUS {
			stages[k] += v
		}
		if len(e.Review) > 0 {
			reviewed++
		}
		if e.Error != "" {
			failed++
			key := e.ErrorKind
			if e.FailedStage != "" {
				key += "/" + e.FailedStage
			}
			counts[key]++
		}
		if written%500 == 0 {
			w.Flush()
			fmt.Fprintf(stderr, "%d/%d (%d failed)\n", written, len(todo), failed)
		}
	}

	// Workers take batches; a batch that times out keeps the functions that
	// finished, records the one that was running and requeues the rest.
	// Batches go out largest functions first, a large function alone: a few
	// big functions take most of the time, and left to the end of an
	// address-ordered queue they ran one after another on one worker while
	// the others sat idle (longest-processing-time-first scheduling).
	batches := corpusBatches(todo, starts)
	queue := make(chan []uint64, len(batches)+len(todo))
	for _, b := range batches {
		queue <- b
	}
	var pending sync.WaitGroup
	pending.Add(len(todo))
	go func() { pending.Wait(); close(queue) }()
	var wg sync.WaitGroup
	start := time.Now()
	for range *jobs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for vas := range queue {
				if ctx.Err() != nil {
					pending.Add(-len(vas))
					continue
				}
				n, isolate := corpusBatch(ctx, decompileRequest{Profile: *profile, Path: bin, PDBPath: *pdbPath, PDBForce: *pdbForce, IL2CPPScript: *il2cppScript}, vas, *perFunc, write)
				pending.Add(-n)
				rest := vas[n:]
				if isolate {
					queue <- rest[:1]
					rest = rest[1:]
				}
				if len(rest) > 0 {
					queue <- rest
				}
			}
		}()
	}
	wg.Wait()
	w.Flush()
	fmt.Fprintf(stderr, "done: %d written (%d failed) in %s -> %s\n", written, failed, time.Since(start).Round(time.Second), *out)
	if *profile {
		fmt.Fprintf(stderr, "stage_us=%v review=%d\n", stages, reviewed)
	}
	if failed > 0 {
		for _, key := range slices.Sorted(maps.Keys(counts)) {
			fmt.Fprintf(stderr, "  %s: %d\n", key, counts[key])
		}
		fmt.Fprintf(stderr, "%d entries have \"error\" instead of \"c\". Rerun with a larger -timeout to retry only those, or decompile one with analyze decompile timeout_sec (max %d)\n", failed, decompileMaxTimeout)
	}
	if ctx.Err() != nil {
		return 130
	}
	return 0
}

// corpusBatch decompiles vas on a pooled worker, writing an entry for each
// function settled, and returns how many were (a prefix of vas). isolate asks
// the caller to rerun the next function alone: when a batch times out or its
// worker dies, the function running then may have had less than perFunc of
// the shared budget, so a failure is recorded only for a function run alone.
func corpusBatch(ctx context.Context, req decompileRequest, vas []uint64, perFunc int, write func(corpusEntry)) (n int, isolate bool) {
	req.Targets = make([]string, len(vas))
	for i, va := range vas {
		req.Targets[i] = fmt.Sprintf("0x%x", va)
	}
	req.MemLimitMB = decompileMemLimitMB
	lines, failure := decompileRunner(ctx, req, time.Duration(perFunc*len(vas))*time.Second)
	for _, l := range lines {
		if l.Kind != "result" || n >= len(vas) {
			continue
		}
		e := corpusEntry{Entry: req.Targets[n], Name: l.Name, C: l.C, Secs: l.Secs, StageUS: l.StageUS, Review: l.review()}
		if l.Error != "" {
			e.Error = l.ErrorKind + ": " + l.Error
			e.ErrorKind, e.FailedStage, e.Partial = l.ErrorKind, l.FailedStage, l.Partial
		}
		write(e)
		n++
	}
	if n < len(vas) && ctx.Err() == nil {
		if failure != "" {
			if len(vas) > 1 {
				return n, true
			}
			t := req.Targets[n]
			e := corpusEntry{Entry: t, ErrorKind: workerFailureKind(failure), Error: failure + ". Rerun decompile-all with a larger -timeout to retry the error entries. " + decompileSuggestion("timeout", t)}
			for _, l := range lines {
				if l.Kind == "fatal" && l.Target == t {
					e.FailedStage, e.Partial, e.Review = l.FailedStage, l.Partial, l.review()
				}
			}
			write(e)
			return n + 1, false
		}
		// A fatal on one target leaves later entries pending. A load
		// failure applies to the whole request and must not loop.
		msg := "no result from the decompile worker"
		kind := "worker"
		for _, l := range lines {
			if l.Kind == "fatal" {
				kind = l.ErrorKind
				msg = l.ErrorKind + ": " + l.Error
				if kind == "memory" && l.Target != req.Targets[n] && len(vas) > 1 {
					return n, true
				}
				if l.Target == req.Targets[n] {
					write(corpusEntry{Entry: l.Target, ErrorKind: kind, Error: msg, FailedStage: l.FailedStage, Partial: l.Partial, Review: l.review()})
					return n + 1, false
				}
			}
		}
		for ; n < len(vas); n++ {
			write(corpusEntry{Entry: req.Targets[n], ErrorKind: kind, Error: msg})
		}
	}
	return n, false
}

// loadCorpus returns the functions an existing corpus file holds C for and
// how many error entries it dropped. Error entries and unparsable lines (a
// line cut off by a killed run) are removed from the file so the rerun that
// retries them appends without duplicates or a corrupt join.
func loadCorpus(path string) (done map[uint64]bool, dropped int, err error) {
	done, dropped, bad, err := scanCorpus(path, nil)
	if err != nil || dropped+bad == 0 {
		if os.IsNotExist(err) {
			return map[uint64]bool{}, 0, nil
		}
		return done, dropped, err
	}
	tmp := path + ".tmp"
	g, err := os.Create(tmp)
	if err != nil {
		return nil, 0, err
	}
	w := bufio.NewWriter(g)
	_, _, _, err = scanCorpus(path, func(line []byte) {
		w.Write(line)
		w.WriteByte('\n')
	})
	if err == nil {
		err = w.Flush()
	}
	if cerr := g.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
		return nil, 0, err
	}
	return done, dropped, nil
}

// scanCorpus reads a corpus file, passing each line that holds C to keep.
func scanCorpus(path string, keep func([]byte)) (done map[uint64]bool, dropped, bad int, err error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, 0, err
	}
	defer f.Close()
	done = map[uint64]bool{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 256<<20)
	for sc.Scan() {
		var e corpusEntry
		var va uint64
		if json.Unmarshal(sc.Bytes(), &e) != nil {
			bad++
			continue
		}
		if _, err := fmt.Sscanf(e.Entry, "0x%x", &va); err != nil {
			bad++
			continue
		}
		if e.Error != "" {
			dropped++
			continue
		}
		done[va] = true
		if keep != nil {
			keep(sc.Bytes())
		}
	}
	return done, dropped, bad, sc.Err()
}

// corpusBatches groups vas, largest first, into batches of at most 32
// functions and about 8 KB of code; a function's size is the distance to
// the next known start.
func corpusBatches(vas, starts []uint64) [][]uint64 {
	size := func(va uint64) uint64 {
		i := sort.Search(len(starts), func(i int) bool { return starts[i] > va })
		if i == len(starts) {
			return 4096
		}
		return min(starts[i]-va, 1<<20)
	}
	sorted := append([]uint64(nil), vas...)
	sizes := make(map[uint64]uint64, len(sorted))
	for _, va := range sorted {
		sizes[va] = size(va)
	}
	sort.SliceStable(sorted, func(i, j int) bool { return sizes[sorted[i]] > sizes[sorted[j]] })
	var out [][]uint64
	var cur []uint64
	var bytes uint64
	for _, va := range sorted {
		if len(cur) > 0 && (len(cur) == 32 || bytes+sizes[va] > 8192) {
			out = append(out, cur)
			cur, bytes = nil, 0
		}
		cur = append(cur, va)
		bytes += sizes[va]
	}
	if len(cur) > 0 {
		out = append(out, cur)
	}
	return out
}

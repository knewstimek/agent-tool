package analyze

import (
	"fmt"
	"runtime/metrics"
	"strings"
	"time"

	"github.com/knewstimek/gosleigh/pkg/decomp"
	"github.com/knewstimek/gosleigh/pkg/ext/branchassume"
)

func heapObjects() uint64 {
	s := []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}}
	metrics.Read(s)
	return s[0].Value.Uint64()
}

func retainFlow(mb int, used uint64) bool {
	if mb <= 0 {
		mb = decompileMemLimitMB
	}
	// Leave headroom for the next request and for the worker watchdog.
	return used < (uint64(mb)<<20)*2/3
}

func (t *decompileTarget) runTarget(target string, req decompileRequest, assume map[uint64]branchassume.Direction) decompileLine {
	if !req.Profile {
		return t.decompileAssuming(target, req.MaxInstructions, false, assume, req.Query)
	}
	notify := t.progress
	defer func() { t.progress = notify }()
	totals := map[string]time.Duration{}
	last, phase := time.Now(), "setup"
	advance := func(next string) {
		now := time.Now()
		totals[phase] += now.Sub(last)
		phase, last = next, now
	}
	t.progress = func(stage string, preview *decomp.BuildPreview) {
		advance(stage)
		if notify != nil {
			notify(stage, preview)
		}
	}
	line := t.decompileAssuming(target, req.MaxInstructions, false, assume, req.Query)
	advance("")
	line.StageUS = make(map[string]int64, len(totals))
	for k, d := range totals {
		line.StageUS[k] = d.Microseconds()
	}
	return line
}

func (r decompileLine) review() []string {
	var reasons []string
	if len(r.Assumed) > 0 {
		reasons = append(reasons, "assumed_branches")
	}
	if len(r.Bounded) > 0 {
		reasons = append(reasons, "bounded_flow")
	}
	if len(r.Warnings) > 0 || strings.Contains(r.C, "WARNING:") {
		reasons = append(reasons, "warnings")
	}
	if r.Inspection != nil && r.Inspection.Summary.UnresolvedJumps > 0 {
		reasons = append(reasons, "unresolved_jumps")
	}
	if r.Partial != nil {
		reasons = append(reasons, "partial")
	}
	return reasons
}

func (r decompileLine) diagnostics(row resultRow, sb *strings.Builder) {
	if len(r.StageUS) > 0 {
		if row != nil {
			row["stage_us"], row["session_hit"] = r.StageUS, r.SessionHit
		} else {
			fmt.Fprintf(sb, "// stage_us=%v session_hit=%t\n", r.StageUS, r.SessionHit)
		}
	}
	if reasons := r.review(); len(reasons) > 0 {
		if row != nil {
			row["confidence"] = "limited"
			row["review_reasons"] = reasons
		} else {
			fmt.Fprintf(sb, "// confidence=limited review_reasons=%s\n", strings.Join(reasons, ","))
		}
	}
}

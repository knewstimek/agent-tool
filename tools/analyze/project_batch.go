package analyze

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"
)

type ProjectJob struct {
	ID         string `json:"id"`
	Kind       string `json:"kind,omitempty"`
	Query      string `json:"query,omitempty"`
	From       string `json:"from,omitempty"`
	FromKey    string `json:"from_key,omitempty"`
	Match      string `json:"match,omitempty"`
	Summary    bool   `json:"summary,omitempty"`
	MaxResults int    `json:"max_results,omitempty"`
	MaxChars   int    `json:"max_chars,omitempty"`
	TimeoutMS  int    `json:"timeout_ms,omitempty"`
}
type batchHit struct {
	kind, key, body string
}

func (h *batchHit) row() resultRow {
	return resultRow{"kind": h.kind, "key": h.key, "data": json.RawMessage(h.body)}
}
func (h *batchHit) field(key string) string {
	if key == "key" {
		return h.key
	}
	if key == "kind" {
		return h.kind
	}
	var r resultRow
	dec := json.NewDecoder(strings.NewReader(h.body))
	dec.UseNumber()
	if dec.Decode(&r) != nil {
		return ""
	}
	value, ok := rowField(r, strings.TrimPrefix(key, "data."))
	if !ok || value == nil {
		return ""
	}
	return fmt.Sprint(value)
}

type jobOutput struct {
	done   chan struct{}
	rows   []*batchHit
	result resultRow
}

func (p *analysisProject) batch() (resultRow, error) {
	if len(p.Jobs) == 0 || len(p.Jobs) > 16 {
		return nil, fmt.Errorf("supply 1-16 jobs")
	}
	if p.in.MaxOutputChars < 256*len(p.Jobs)+256 {
		return nil, fmt.Errorf("increase max_output_chars for job summaries")
	}
	m, err := p.member(p.Member)
	if err != nil {
		return nil, err
	}
	byID := map[string]*jobOutput{}
	results := make([]*jobOutput, len(p.Jobs))
	for i, j := range p.Jobs {
		if j.ID == "" || len(j.ID) > 48 || byID[j.ID] != nil {
			return nil, fmt.Errorf("job IDs must be unique and 1-48 bytes")
		}
		slot := &jobOutput{done: make(chan struct{}), result: resultRow{"id": j.ID}}
		if j.From != "" && byID[j.From] == nil {
			slot.result["error"] = "from requires an earlier job"
		}
		results[i] = slot
		byID[j.ID] = slot
	}
	if _, err = p.ensureIndex(m); err != nil {
		return nil, err
	}
	var snapshot []*batchHit
	var kinds []any
	all := false
	for _, job := range p.Jobs {
		if job.Kind == "" {
			all = true
			break
		}
		kinds = append(kinds, job.Kind)
	}
	query := "SELECT kind,key,body FROM items WHERE member=?"
	args := []any{m.ID}
	if !all {
		query += " AND kind IN (" + strings.TrimSuffix(strings.Repeat("?,", len(kinds)), ",") + ")"
		args = append(args, kinds...)
	}
	rows, err := p.db.QueryContext(p.ctx, query+" ORDER BY kind,key", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	budget := 128 << 20
	for rows.Next() {
		var hit batchHit
		if err = rows.Scan(&hit.kind, &hit.key, &hit.body); err != nil {
			return nil, err
		}
		budget -= len(hit.kind) + len(hit.key) + len(hit.body) + 192
		if budget < 0 {
			return nil, fmt.Errorf("batch snapshot exceeds 128 MiB, narrow job kinds")
		}
		snapshot = append(snapshot, &hit)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	p.metrics["snapshot_rows"] = len(snapshot)
	workers := make(chan struct{}, min(analysisThreads(), len(p.Jobs)))
	var wg sync.WaitGroup
	for i, job := range p.Jobs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			dst := results[i]
			defer close(dst.done)
			var src *jobOutput
			if job.From != "" && dst.result["error"] == nil {
				src = byID[job.From]
				<-src.done
			}
			workers <- struct{}{}
			defer func() { <-workers }()
			job.execute(p.ctx, src, dst, snapshot, p.Profile)
		}()
	}
	wg.Wait()
	replies := make([]resultRow, len(results))
	remaining := p.in.MaxOutputChars - 128 - 32*len(results)
	for i, slot := range results {
		replies[i] = slot.result
		b, _ := json.Marshal(slot.result)
		remaining -= len(b) + 1
	}
	for i, slot := range results {
		job := p.Jobs[i]
		if slot.result["status"] != "ok" || job.Summary {
			continue
		}
		capRows := job.MaxResults
		if capRows == 0 {
			capRows = p.in.MaxResults
		}
		limit := remaining
		if job.MaxChars > 0 {
			limit = min(limit, job.MaxChars)
		}
		output := []json.RawMessage{}
		for _, hit := range slot.rows {
			b, _ := json.Marshal(hit.row())
			n := len(b) + 1
			if len(output) >= capRows || n > limit {
				break
			}
			output = append(output, b)
			limit -= n
			remaining -= n
		}
		slot.result["rows"] = output
		slot.result["partial"] = len(output) < len(slot.rows)
	}
	return resultRow{"member": m.ID, "jobs": replies}, nil
}
func (j ProjectJob) execute(ctx context.Context, src, dst *jobOutput, snapshot []*batchHit, profile bool) {
	start := time.Now()
	if profile {
		defer func() { dst.result["elapsed_us"] = time.Since(start).Microseconds() }()
	}
	dst.result["status"] = "error"
	if dst.result["error"] != nil {
		return
	}
	if src != nil && src.result["status"] != "ok" {
		dst.result["error"] = "source job failed"
		return
	}
	if j.MaxResults < 0 || j.MaxChars < 0 || j.TimeoutMS < 0 || j.TimeoutMS > 600000 || (j.FromKey == "") != (j.Match == "") || src == nil && j.Match != "" {
		dst.result["error"] = "invalid limits or matching fields"
		return
	}
	switch j.Kind {
	case "", "format", "symbol", "function", "reference", "string", "type", "library", "import":
	default:
		dst.result["error"] = "unknown index kind"
		return
	}
	if j.TimeoutMS > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(j.TimeoutMS)*time.Millisecond)
		defer cancel()
	}
	cancelled := func() bool {
		if ctx.Err() != nil {
			dst.result["status"] = "cancelled"
			dst.result["error"] = ctx.Err().Error()
			dst.rows = nil
			return true
		}
		return false
	}
	if cancelled() {
		return
	}
	var keys map[string]bool
	if src != nil {
		if j.Match == "" {
			snapshot = src.rows
		} else {
			keys = map[string]bool{}
			for _, h := range src.rows {
				if cancelled() {
					return
				}
				if key := h.field(j.FromKey); key != "" {
					keys[key] = true
				}
			}
		}
	}
	query := strings.ToLower(j.Query)
	for _, h := range snapshot {
		if cancelled() {
			return
		}
		if j.Kind != "" && h.kind != j.Kind {
			continue
		}
		if query != "" && !strings.Contains(strings.ToLower(h.key), query) && !strings.Contains(strings.ToLower(h.body), query) {
			continue
		}
		if keys != nil && !keys[h.field(j.Match)] {
			continue
		}
		dst.rows = append(dst.rows, h)
	}
	dst.result["status"] = "ok"
	dst.result["total"] = len(dst.rows)
}

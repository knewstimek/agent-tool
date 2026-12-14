package analyze

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

type indexedItem struct {
	function  bool
	Encoding  string `json:"encoding,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
	Length    int64  `json:"length,omitempty"`
	Key       string `json:"key"`
	Name      string `json:"name,omitempty"`
	Digest    string `json:"digest,omitempty"`
	VA        string `json:"va,omitempty"`
	RVA       string `json:"rva,omitempty"`
	Size      int    `json:"size,omitempty"`
	Value     string `json:"value,omitempty"`
}
type itemChange struct {
	Before     *indexedItem `json:"before,omitempty"`
	After      *indexedItem `json:"after,omitempty"`
	State      string       `json:"state"`
	Reason     string       `json:"reason"`
	Confidence string       `json:"confidence"`
	Dependents bool         `json:"dependency_changed,omitempty"`
	Candidates []string     `json:"review_links,omitempty"`
}

func matchItems(old, newer []*indexedItem) []itemChange {
	byKey := map[string]*indexedItem{}
	byHash, byName := map[string][]*indexedItem{}, map[string][]*indexedItem{}
	oldHashes, oldNames := map[string]int{}, map[string]int{}
	for _, x := range old {
		oldHashes[x.Digest]++
		oldNames[x.Name]++
	}
	for _, x := range newer {
		byKey[x.Key] = x
		byHash[x.Digest] = append(byHash[x.Digest], x)
		byName[x.Name] = append(byName[x.Name], x)
	}
	matched := map[string]bool{}
	changes := []itemChange{}
	for pass := 0; pass < 4; pass++ {
		for _, x := range old {
			if matched[x.Key] {
				continue
			}
			var y *indexedItem
			state, reason, confidence := "changed", "same key", "medium"
			switch pass {
			case 0:
				y = byKey[x.Key]
				if y == nil || x.Digest != y.Digest {
					continue
				}
				state, reason, confidence = "unchanged", "same key and digest", "high"
			case 1:
				if x.Digest == "" || oldHashes[x.Digest] != 1 || len(byHash[x.Digest]) != 1 {
					continue
				}
				y = byHash[x.Digest][0]
				state, reason, confidence = "moved", "unique matching digest", "high"
			case 2:
				if x.Name == "" || oldNames[x.Name] != 1 || len(byName[x.Name]) != 1 {
					continue
				}
				y = byName[x.Name][0]
				reason = "unique matching name"
			case 3:
				y = byKey[x.Key]
				if y != nil && x.function && (x.Name == "" || y.Name == "" || oldNames[x.Name] > 1 || len(byName[y.Name]) > 1) {
					state, reason, confidence = "review", "address alone is ambiguous", "low"
				} else if y != nil && x.Name != "" && y.Name != "" && x.Name != y.Name {
					state, reason, confidence = "review", "different names at same key", "low"
				}
			}
			if y == nil || byKey[y.Key] == nil {
				continue
			}
			if state == "unchanged" && x.Name != y.Name {
				state, reason = "changed", "symbol changed"
			}
			if state == "unchanged" && x.VA != y.VA {
				state, reason = "moved", "image base changed"
			}
			changes = append(changes, itemChange{Before: x, After: y, State: state, Reason: reason, Confidence: confidence})
			delete(byKey, y.Key)
			matched[x.Key] = true
		}
	}
	for _, x := range old {
		if matched[x.Key] {
			continue
		}
		c := itemChange{Before: x, State: "removed", Reason: "no match", Confidence: "medium"}
		if len(byHash[x.Digest]) > 0 || x.Name != "" && len(byName[x.Name]) > 0 {
			c.State = "review"
			c.Reason = "ambiguous match"
			c.Confidence = "low"
		}
		changes = append(changes, c)
	}
	for _, x := range newer {
		if byKey[x.Key] == nil {
			continue
		}
		c := itemChange{After: x, State: "added", Reason: "no match", Confidence: "medium"}
		if oldHashes[x.Digest] > 0 || x.Name != "" && oldNames[x.Name] > 0 {
			c.State = "review"
			c.Reason = "ambiguous match"
			c.Confidence = "low"
		}
		changes = append(changes, c)
	}
	return changes
}
func (p *analysisProject) loadItems(tx *sql.Tx, id int64, kind string) ([]*indexedItem, error) {
	var ready int
	if err := tx.QueryRowContext(p.ctx, "SELECT 1 FROM index_state WHERE member=?", id).Scan(&ready); err != nil {
		return nil, fmt.Errorf("index member %d before comparing", id)
	}
	rows, err := tx.QueryContext(p.ctx, "SELECT key,body FROM items WHERE member=? AND kind=? ORDER BY key", id, kind)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := []*indexedItem{}
	for rows.Next() {
		var key, body string
		if err := rows.Scan(&key, &body); err != nil {
			return nil, err
		}
		x := &indexedItem{}
		if err = json.Unmarshal([]byte(body), x); err != nil {
			return nil, err
		}
		x.Key = key
		x.function = kind == "function"
		if kind != "function" {
			if kind == "string" {
				if x.Truncated && x.Digest == "" {
					return nil, fmt.Errorf("legacy truncated text in member %d, rebuild its index", id)
				}
				if x.Digest == "" {
					x.Digest = functionDigest(kind, []byte(x.Value))
				}
				x.Digest = x.Encoding + ":" + x.Digest
			} else {
				x.Digest = functionDigest(kind, []byte(body))
			}
		}
		list = append(list, x)
	}
	return list, rows.Err()
}

func (p *analysisProject) compare() (resultRow, error) {
	dst, err := p.member(p.Member)
	if err != nil {
		return nil, err
	}
	parent := p.Parent
	if parent == 0 {
		parent = dst.Parent
	}
	src, err := p.member(parent)
	if err != nil {
		return nil, fmt.Errorf("select a parent in this project")
	}
	kind := p.Kind
	if kind == "" {
		kind = "function"
	}
	switch kind {
	case "function", "type", "string", "symbol", "reference", "import":
	default:
		return nil, fmt.Errorf("unknown comparison kind")
	}
	tx, err := p.db.BeginTx(p.ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if kind == "string" {
		var compatible int
		err = tx.QueryRowContext(p.ctx, `SELECT a.engine=b.engine AND a.minlen=b.minlen AND
 coalesce(json_extract(a.summary,'$.encoding'),'ascii')=coalesce(json_extract(b.summary,'$.encoding'),'ascii')
 FROM index_state a,index_state b WHERE a.member=? AND b.member=?`, src.ID, dst.ID).Scan(&compatible)
		if err == sql.ErrNoRows {
			return nil, fmt.Errorf("index both members before comparing")
		}
		if err != nil {
			return nil, err
		}
		if compatible == 0 {
			return nil, fmt.Errorf("incompatible string indexes, re-index both with the same tool, min_length and encoding")
		}
	}
	a, err := p.loadItems(tx, src.ID, kind)
	if err != nil {
		return nil, err
	}
	b, err := p.loadItems(tx, dst.ID, kind)
	if err != nil {
		return nil, err
	}
	changes := matchItems(a, b)
	links := map[string][]string{}
	rows, err := tx.QueryContext(p.ctx, `SELECT json_extract(body,'$.va'),'annotation:'||key FROM links WHERE kind='annotation' AND member=?
 UNION ALL SELECT json_extract(body,'$.record.target'),kind||':'||key||'@'||revision FROM latest_records WHERE member=? AND json_extract(body,'$.record.target') IS NOT NULL ORDER BY 2`, src.ID, src.ID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var key, ref string
		if err = rows.Scan(&key, &ref); err != nil {
			rows.Close()
			return nil, err
		}
		links[key] = append(links[key], ref)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	affected := map[string]bool{}
	if kind == "function" {
		edges := map[string][]string{}
		rows, err = tx.QueryContext(p.ctx, `SELECT json_extract(body,'$.source'),json_extract(body,'$.target') FROM items WHERE kind='reference' AND member IN (?,?)`, src.ID, dst.ID)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var from, to string
			if err = rows.Scan(&from, &to); err != nil {
				rows.Close()
				return nil, err
			}
			edges[to] = append(edges[to], from)
		}
		if err = rows.Err(); err != nil {
			return nil, err
		}
		var queue []string
		for _, c := range changes {
			if c.State != "unchanged" {
				for _, x := range []*indexedItem{c.Before, c.After} {
					if x != nil {
						queue = append(queue, x.Key)
					}
				}
			}
		}
		for len(queue) > 0 {
			k := queue[0]
			queue = queue[1:]
			for _, caller := range edges[k] {
				if !affected[caller] {
					affected[caller] = true
					queue = append(queue, caller)
				}
			}
		}
	}
	counts := map[string]int{}
	output := []json.RawMessage{}
	skipped, used, total := 0, 0, 0
	partial := false
	for i := range changes {
		c := &changes[i]
		if c.Before != nil {
			x := c.Before
			if c.State == "unchanged" && affected[x.Key] {
				c.Dependents = true
				c.Reason = "referenced function changed"
				counts["affected"]++
			}
			for _, key := range []string{x.Key, x.Name, x.VA, x.RVA} {
				if key != "" {
					c.Candidates = append(c.Candidates, links[key]...)
				}
			}
			if x.Name != "" && c.After != nil && x.Name != c.After.Name {
				c.Candidates = append(c.Candidates, "name:"+x.Name)
			}
			sort.Strings(c.Candidates)
		}
		counts[c.State]++
		if p.Query != "" && !strings.EqualFold(c.State, p.Query) && !(p.Query == "affected" && c.Dependents) {
			continue
		}
		total++
		if skipped < p.in.ResultOffset {
			skipped++
			continue
		}
		if partial {
			continue
		}
		data, _ := json.Marshal(c)
		if len(output) >= p.in.MaxResults || used+len(data)+512 > p.in.MaxOutputChars {
			if len(output) == 0 {
				return nil, fmt.Errorf("increase max_output_chars for comparison")
			}
			partial = true
			continue
		}
		output = append(output, data)
		used += len(data) + 1
	}
	reply := resultRow{"parent": src.ID, "member": dst.ID, "kind": kind, "counts": counts, "total": total, "rows": output}
	if partial {
		reply["next_offset"] = p.in.ResultOffset + len(output)
	}
	return reply, nil
}

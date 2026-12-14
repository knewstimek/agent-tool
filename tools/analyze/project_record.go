package analyze

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

const recordSchema = `
CREATE TABLE IF NOT EXISTS records(seq INTEGER PRIMARY KEY,project TEXT NOT NULL, member INTEGER NOT NULL, key TEXT NOT NULL, revision INTEGER NOT NULL,kind TEXT NOT NULL,body TEXT NOT NULL,UNIQUE(project,key,revision));
CREATE INDEX IF NOT EXISTS record_scope ON records(project,member,kind);
CREATE VIEW IF NOT EXISTS latest_records AS SELECT a.* FROM records a WHERE NOT EXISTS(SELECT 1 FROM records b WHERE b.project=a.project AND b.key=a.key AND b.revision>a.revision);
`

type ProjectRecord struct {
	Session      string            `json:"session,omitempty"`
	Next         string            `json:"next,omitempty"`
	Title        string            `json:"title,omitempty"`
	Text         string            `json:"text,omitempty"`
	State        string            `json:"state,omitempty"`
	Confidence   *float64          `json:"confidence,omitempty"`
	Source       string            `json:"source,omitempty"`
	Evidence     []string          `json:"evidence,omitempty"`
	Related      []string          `json:"related,omitempty"`
	Annotation   string            `json:"annotation,omitempty"`
	Target       string            `json:"target,omitempty"`
	Layout       *PERead           `json:"layout,omitempty"`
	Enum         map[string]string `json:"enum,omitempty"`
	TypeKey      string            `json:"type_key,omitempty"`
	TypeRevision int               `json:"type_revision,omitempty"`
	Result       string            `json:"result,omitempty"`
	Request      map[string]any    `json:"request,omitempty"`
}
type projectResult struct {
	Name          string `json:"name"`
	Operation     string `json:"operation"`
	Rows          int    `json:"rows"`
	Partial       bool   `json:"partial"`
	SHA256        string `json:"sha256"`
	SecondSHA256  string `json:"second_sha256,omitempty"`
	ArchiveSHA256 string `json:"archive_sha256"`
}

type projectEntry struct {
	Member   int64               `json:"member"`
	Key      string              `json:"key"`
	Revision int                 `json:"revision"`
	Kind     string              `json:"kind"`
	Body     ProjectRecord       `json:"record"`
	Note     *analysisAnnotation `json:"note,omitempty"`
	Snapshot *projectResult      `json:"result_snapshot,omitempty"`
}

func (p *analysisProject) entry(key string, rev int) (projectEntry, error) {
	var raw string
	var entry projectEntry
	err := p.db.QueryRowContext(p.ctx, "SELECT body FROM records WHERE project=? AND key=? AND (?=0 OR revision=?) ORDER BY revision DESC LIMIT 1", p.Name, key, rev, rev).Scan(&raw)
	if err != nil {
		return entry, fmt.Errorf("unknown project record %q revision %d", key, rev)
	}
	err = json.Unmarshal([]byte(raw), &entry)
	return entry, err
}
func (p *analysisProject) records() (resultRow, error) {
	switch p.Action {
	case "records", "history":
		table := "latest_records"
		if p.Action == "history" {
			table = "records"
		}
		return p.page(`SELECT CASE WHEN json_extract(r.body,'$.record.result') IS NULL THEN r.body
 ELSE json_set(r.body,'$.result_status',CASE
   WHEN json_extract(r.body,'$.result_snapshot.archive_sha256') IS NULL THEN 'unverified'
   WHEN l.body IS NULL THEN 'missing'
   WHEN json_extract(l.body,'$.archive_sha256') IS NULL THEN 'unverified'
   WHEN json_extract(r.body,'$.result_snapshot.archive_sha256')=json_extract(l.body,'$.archive_sha256') THEN 'linked'
   ELSE 'replaced' END) END
 FROM `+table+` r LEFT JOIN links l ON l.member=r.member AND l.kind='result' AND l.key=json_extract(r.body,'$.record.result')
 WHERE r.project=? AND (?=0 OR r.member=?) AND (?='' OR r.kind=?) AND (?='' OR r.key=?) AND instr(lower(r.body),lower(?))>0 ORDER BY r.seq DESC`, p.Name, p.Member, p.Member, p.Kind, p.Kind, p.Key, p.Key, p.Query)
	case "replay":
		entry, err := p.entry(p.Key, p.Revision)
		if err != nil {
			return nil, err
		}
		if entry.Kind != "query" {
			return nil, fmt.Errorf("replay requires a saved query")
		}
		m, err := p.member(entry.Member)
		if err != nil {
			return nil, err
		}
		if err = p.checkSource(m); err != nil {
			return nil, err
		}
		args, err := projectRequest(entry.Body.Request)
		if err != nil {
			return nil, err
		}
		args.FilePath = m.Path
		args.scope = p.in.scope
		args.MaxOutputChars = min(p.in.MaxOutputChars-256, defaultAnalyzeOutputChars)
		args.MaxResults = p.in.MaxResults
		args.ResultOffset = p.in.ResultOffset
		r, out, err := handleAnalysis(p.ctx, p.req, args)
		if err != nil {
			return nil, err
		}
		if r.IsError {
			return nil, fmt.Errorf("query: %s", out.Result)
		}
		return resultRow{"key": entry.Key, "revision": entry.Revision, "page": json.RawMessage(out.Result)}, nil
	}
	if p.Record == nil || strings.TrimSpace(p.Key) == "" || len(p.Key) > 128 || p.Revision < 0 {
		return nil, fmt.Errorf("put requires key, kind, member and record")
	}
	member, err := p.member(p.Member)
	if err != nil {
		return nil, err
	}
	r := *p.Record
	e := projectEntry{Key: p.Key, Member: p.Member, Kind: p.Kind, Revision: p.Revision + 1}
	if r.Confidence != nil && (*r.Confidence < 0 || *r.Confidence > 1) {
		return nil, fmt.Errorf("confidence must be 0-1")
	}
	if r.Annotation != "" {
		var raw string
		err := p.db.QueryRowContext(p.ctx, "SELECT body FROM links WHERE member=? AND kind='annotation' AND key=?", p.Member, r.Annotation).Scan(&raw)
		if err != nil {
			return nil, fmt.Errorf("annotation not linked to this member, refresh registration")
		}
		if err = json.Unmarshal([]byte(raw), &e.Note); err != nil {
			return nil, err
		}
		if r.Target == "" {
			r.Target = e.Note.VA
		}
	}
	if r.Result != "" {
		var raw string
		if err := p.db.QueryRowContext(p.ctx, "SELECT body FROM links WHERE member=? AND kind='result' AND key=?", p.Member, r.Result).Scan(&raw); err != nil {
			return nil, fmt.Errorf("saved result not linked, refresh registration")
		}
		if err = json.Unmarshal([]byte(raw), &e.Snapshot); err != nil {
			return nil, err
		}
		path, err := p.in.scope.archiveFile(member.Path, "result", r.Result)
		if err != nil {
			return nil, err
		}
		if e.Snapshot == nil || e.Snapshot.ArchiveSHA256 == "" || !commonAllowAnnotationPath(path) {
			return nil, fmt.Errorf("saved result unverified, refresh registration")
		}
		hash, err := binarySHA256(p.ctx, path)
		if err != nil || hash != e.Snapshot.ArchiveSHA256 {
			return nil, fmt.Errorf("saved result changed or missing, refresh registration")
		}
	}
	if len(r.Related) > 64 {
		return nil, fmt.Errorf("at most 64 related keys")
	}
	for _, key := range r.Related {
		if _, err = p.entry(key, 0); err != nil {
			return nil, err
		}
	}
	if r.TypeKey != "" {
		typ, err := p.entry(r.TypeKey, r.TypeRevision)
		if err != nil {
			return nil, err
		}
		if typ.Kind != "struct" && typ.Kind != "enum" {
			return nil, fmt.Errorf("type_key must reference a struct or enum")
		}
		r.TypeRevision = typ.Revision
		if p.Kind == "query" && typ.Body.Layout != nil {
			args, err := projectRequest(r.Request)
			if err != nil {
				return nil, err
			}
			if args.Operation != "pe_read" || len(args.Reads) == 0 {
				return nil, fmt.Errorf("typed queries require pe_read and reads")
			}
			for i := range args.Reads {
				read := &args.Reads[i]
				if read.Types != "" || read.Fields != nil || read.Stride != 0 || read.Layout != "" {
					return nil, fmt.Errorf("type_key supplies the layout")
				}
				read.Types = typ.Body.Layout.Types
				read.Fields = typ.Body.Layout.Fields
				read.Stride = typ.Body.Layout.Stride
			}
			copied := map[string]any{}
			for k, v := range r.Request {
				copied[k] = v
			}
			copied["reads"] = args.Reads
			r.Request = copied
		}
	}
	switch p.Kind {
	case "task", "progress":
		if r.Session == "" || r.Text == "" {
			return nil, fmt.Errorf("task or progress requires session and text")
		}
		if p.Kind == "task" && r.State != "open" && r.State != "done" {
			return nil, fmt.Errorf("use open or done for tasks")
		}
		if p.Kind == "progress" && (r.Target == "" || r.Next == "") {
			return nil, fmt.Errorf("progress requires target and next")
		}
	case "finding":
		if r.State != "fact" && r.State != "hypothesis" {
			return nil, fmt.Errorf("finding state must be fact or hypothesis")
		}
		if r.Text == "" || r.Source == "" || len(r.Evidence) == 0 && e.Note == nil {
			return nil, fmt.Errorf("supply text, source and evidence or annotation")
		}
	case "struct":
		if r.Layout == nil || r.Target == "" {
			return nil, fmt.Errorf("struct requires layout and target")
		}
		layout := *r.Layout
		if layout.SavedLayout != "" {
			layout, err = p.in.scope.loadLayout(layout.SavedLayout)
			if err != nil {
				return nil, err
			}
		}
		if err = validateLayout(layout); err != nil {
			return nil, err
		}
		r.Layout = &layout
	case "enum":
		if len(r.Enum) == 0 || r.Target == "" {
			return nil, fmt.Errorf("enum requires value names and target")
		}
	case "query":
		if _, err = projectRequest(r.Request); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("unknown project record kind %q", p.Kind)
	}
	e.Body = r
	raw, err := json.Marshal(e)
	if err != nil {
		return nil, err
	}
	if len(raw) > hardAnalyzeOutputChars-512 {
		return nil, fmt.Errorf("record too large")
	}
	res, err := p.db.ExecContext(p.ctx, `INSERT INTO records(project,member,key,revision,kind,body)
 SELECT ?,?,?,?,?,? WHERE ?=COALESCE((SELECT max(revision) FROM records WHERE project=? AND key=?),0)
 AND NOT EXISTS(SELECT 1 FROM records WHERE project=? AND key=? AND (kind<>? OR member<>?))`, p.Name, p.Member, p.Key, e.Revision, p.Kind, string(raw), p.Revision, p.Name, p.Key, p.Name, p.Key, p.Kind, p.Member)
	if err != nil {
		return nil, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return nil, err
	}
	if n != 1 {
		return nil, fmt.Errorf("revision conflict or changed scope, read current record")
	}
	return resultRow{"key": p.Key, "revision": e.Revision, "member": p.Member, "type_revision": r.TypeRevision}, nil
}

func (p *analysisProject) checkSource(m projectMember) error {
	if !commonAllowAnnotationPath(m.Path) {
		return fmt.Errorf("symlink not allowed")
	}
	hash, err := binarySHA256(p.ctx, m.Path)
	if err != nil {
		return err
	}
	if hash != m.Hash {
		return fmt.Errorf("source changed, register new version")
	}
	return nil
}
func projectRequest(req map[string]any) (AnalyzeInput, error) {
	var args AnalyzeInput
	raw, err := json.Marshal(req)
	if err != nil {
		return args, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err = dec.Decode(&args); err != nil {
		return args, err
	}
	switch args.Operation {
	case "pe_read", "pe_info", "strings", "pattern_search", "identify", "hexdump", "elf_info", "macho_info", "resource_info", "entropy":
	default:
		return args, fmt.Errorf("unsupported saved operation")
	}
	if args.Project != nil || args.Store != nil || args.FilePath != "" || args.Path != "" || args.FilePathB != "" || args.AnnotationsPath != "" || args.PDBPath != "" || args.ResultID != "" || args.FromResult != "" || args.ResultOptions != nil && args.ResultOptions.Other != "" {
		return args, fmt.Errorf("saved queries use member files and cannot depend on session IDs")
	}
	for _, r := range args.Reads {
		if r.SavedLayout != "" {
			return args, fmt.Errorf("pin a saved layout through a project struct")
		}
	}
	args.OutputFormat = "json"
	return args, nil
}

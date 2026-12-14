package analyze

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type ProjectOptions struct {
	Storage   string         `json:"storage,omitempty" jsonschema:"global (default) or local."`
	Root      string         `json:"root,omitempty" jsonschema:"Local folder. Defaults to workspace."`
	Jobs      []ProjectJob   `json:"jobs,omitempty"`
	Key       string         `json:"key,omitempty"`
	Revision  int            `json:"revision,omitempty"`
	Record    *ProjectRecord `json:"record,omitempty"`
	Profile   bool           `json:"profile,omitempty"`
	Rebuild   bool           `json:"rebuild,omitempty"`
	MinLength int            `json:"min_length,omitempty"`
	Symbols   string         `json:"symbols,omitempty" jsonschema:"Adjacent PDB by default, path or none."`
	Name      string         `json:"name,omitempty"`
	Action    string         `json:"action,omitempty"`
	Member    int64          `json:"member,omitempty"`
	Parent    int64          `json:"parent,omitempty"`
	Query     string         `json:"query,omitempty"`
	Kind      string         `json:"kind,omitempty"`
}
type analysisProject struct {
	metrics resultRow
	ctx     context.Context
	req     *mcp.CallToolRequest
	db      *sql.DB
	in      AnalyzeInput
	ProjectOptions
}
type projectMember struct {
	ID     int64  `json:"member"`
	Path   string `json:"path"`
	Hash   string `json:"sha256"`
	Notes  string `json:"annotations_path"`
	Parent int64  `json:"parent,omitempty"`
}

const projectSchema = recordSchema + indexSchema + `
CREATE TABLE IF NOT EXISTS projects(name TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS members(id INTEGER PRIMARY KEY, project TEXT NOT NULL, path TEXT NOT NULL, digest TEXT NOT NULL, notes TEXT NOT NULL, parent INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS member_files ON members(project,path,id);
CREATE TABLE IF NOT EXISTS links(member INTEGER NOT NULL, kind TEXT NOT NULL, key TEXT NOT NULL, body TEXT NOT NULL, PRIMARY KEY(member,kind,key));
`

func (s storageScope) openProjectDB(ctx context.Context) (*sql.DB, error) {
	var path string
	if s == globalStorage {
		base, err := os.UserConfigDir()
		if err != nil {
			return nil, err
		}
		path = filepath.Join(base, "agent-tool", "analysis-projects.sqlite")
	} else {
		if err := s.init(); err != nil {
			return nil, err
		}
		path = filepath.Join(s.dir(), "project.sqlite")
	}
	var err error
	if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	if !commonAllowAnnotationPath(path) {
		return nil, fmt.Errorf("project database symlink not allowed")
	}
	part := filepath.ToSlash(path)
	if !strings.HasPrefix(part, "/") {
		part = "/" + part
	}
	u := url.URL{Scheme: "file", Path: part, RawQuery: "_pragma=busy_timeout(5000)&_txlock=immediate"}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if err = initProjectDB(ctx, db); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}
func initProjectDB(ctx context.Context, db *sql.DB) error {
	var app, version int
	if err := db.QueryRowContext(ctx, "PRAGMA application_id").Scan(&app); err != nil {
		return err
	}
	if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if app == 1096044626 && version == 1 {
		return nil
	}
	if app != 0 || version != 0 {
		return fmt.Errorf("unsupported project database format")
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var count, known int
	if err = tx.QueryRowContext(ctx, `SELECT count(*),count(*) FILTER(WHERE name IN ('projects','members','links')) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'`).Scan(&count, &known); err != nil {
		return err
	}
	if count > 0 && known != 3 {
		return fmt.Errorf("unrecognized project database")
	}
	if _, err = tx.ExecContext(ctx, projectSchema+"PRAGMA application_id=1096044626; PRAGMA user_version=1;"); err != nil {
		return err
	}
	return tx.Commit()
}

func handleProject(ctx context.Context, req *mcp.CallToolRequest, in AnalyzeInput) (*mcp.CallToolResult, AnalyzeOutput, error) {
	if in.MaxOutputChars < 512 {
		return errorResult("project requires max_output_chars >= 512")
	}
	opt := *in.Project
	if opt.Action != "list" && (strings.TrimSpace(opt.Name) == "" || len(opt.Name) > 128) {
		return errorResult("provide a project name of 1-128 bytes")
	}
	if in.MaxResults <= 0 {
		in.MaxResults = 50
	}
	in.MaxResults = min(500, in.MaxResults)
	start := time.Now()
	if in.scope != globalStorage && opt.Action != "create" {
		if _, err := os.Stat(filepath.Join(in.scope.dir(), "project.sqlite")); os.IsNotExist(err) {
			if opt.Action == "list" {
				return successResult(`{"offset":0,"rows":[]}`)
			}
			return errorResult("no local project database at project.root; create a project first")
		} else if err != nil {
			return errorResult(err.Error())
		}
	}
	db, err := in.scope.openProjectDB(ctx)
	if err != nil {
		return errorResult(err.Error())
	}
	defer db.Close()
	p := &analysisProject{ctx: ctx, req: req, db: db, in: in, ProjectOptions: opt}
	p.metrics = resultRow{"cache_hit": false}
	loaded := time.Now()
	reply, err := p.run()
	if err != nil {
		return errorResult(err.Error())
	}
	if opt.Profile {
		analyzed := time.Now()
		_, err := json.Marshal(reply)
		if err != nil {
			return errorResult(err.Error())
		}
		p.metrics["serialization_us"] = time.Since(analyzed).Microseconds()
		p.metrics["load_us"] = loaded.Sub(start).Microseconds()
		p.metrics["analysis_us"] = analyzed.Sub(loaded).Microseconds()
		p.metrics["elapsed_us"] = time.Since(start).Microseconds()
		if rows, ok := reply["rows"].([]json.RawMessage); ok {
			p.metrics["returned_rows"] = len(rows)
		} else {
			p.metrics["returned_rows"] = 1
		}
		reply["profile"] = p.metrics
	}
	data, err := storeResponse(in, reply)
	if err != nil {
		return errorResult(err.Error())
	}
	return successResult(data)
}
func (p *analysisProject) run() (resultRow, error) {
	if p.Action == "list" {
		return p.page("SELECT json_object('name',name) FROM projects ORDER BY name")
	}
	if p.Action == "create" {
		if _, err := p.db.ExecContext(p.ctx, "INSERT INTO projects VALUES(?)", p.Name); err != nil {
			return nil, err
		}
		return resultRow{"name": p.Name, "created": true}, nil
	}
	var exists int
	if err := p.db.QueryRowContext(p.ctx, "SELECT 1 FROM projects WHERE name=?", p.Name).Scan(&exists); err != nil {
		return nil, fmt.Errorf("unknown project %q", p.Name)
	}
	switch p.Action {
	case "batch":
		return p.batch()
	case "compare":
		return p.compare()
	case "put", "history", "records", "replay":
		return p.records()
	case "index", "clear_index", "lookup":
		return p.index()
	case "register":
		return p.register()
	case "search", "timeline", "tasks":
		return p.search()
	case "open", "summary":
		return p.summary()
	case "files":
		return p.page("SELECT json_object('member',id,'path',path,'sha256',digest,'annotations_path',notes,'parent',parent) FROM members WHERE project=? ORDER BY id DESC", p.Name)
	case "links":
		return p.page("SELECT json_object('member',m.id,'kind',l.kind,'key',l.key,'data',json(l.body)) FROM links l JOIN members m ON m.id=l.member WHERE m.project=? AND (?=0 OR m.id=?) AND (?='' OR l.kind=?) ORDER BY m.id,l.kind,l.key", p.Name, p.Member, p.Member, p.Kind, p.Kind)
	default:
		return nil, fmt.Errorf("unknown project action %q", p.Action)
	}
}
func (p *analysisProject) page(query string, args ...any) (resultRow, error) {
	rows, err := p.db.QueryContext(p.ctx, query+" LIMIT ? OFFSET ?", append(args, p.in.MaxResults+1, p.in.ResultOffset)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []json.RawMessage{}
	resp := resultRow{"offset": p.in.ResultOffset}
	left := p.in.MaxOutputChars - 160
	for rows.Next() {
		var data []byte
		if err := rows.Scan(&data); err != nil {
			return nil, err
		}
		if len(data)+1 > left || len(out) == p.in.MaxResults {
			if len(out) == 0 {
				return nil, fmt.Errorf("increase max_output_chars for one row")
			}
			resp["next_offset"] = p.in.ResultOffset + len(out)
			break
		}
		left -= len(data) + 1
		out = append(out, json.RawMessage(data))
	}
	resp["rows"] = out
	return resp, rows.Err()
}
func (p *analysisProject) member(id int64) (projectMember, error) {
	var m projectMember
	err := p.db.QueryRowContext(p.ctx, "SELECT id,path,digest,notes,parent FROM members WHERE project=? AND id=?", p.Name, id).Scan(&m.ID, &m.Path, &m.Hash, &m.Notes, &m.Parent)
	if err != nil {
		return m, fmt.Errorf("unknown project member %d: %w", id, err)
	}
	m.Path, err = p.in.scope.restore(m.Path)
	if err != nil {
		return m, err
	}
	m.Notes, err = p.in.scope.restore(m.Notes)
	return m, err
}
func (p *analysisProject) summary() (resultRow, error) {
	var files, versions, hashes, annotations, results int
	err := p.db.QueryRowContext(p.ctx, "SELECT count(distinct path),count(*),count(distinct digest) FROM members WHERE project=?", p.Name).Scan(&files, &versions, &hashes)
	if err != nil {
		return nil, err
	}
	err = p.db.QueryRowContext(p.ctx, "SELECT count(distinct case when kind='annotation' then key end),count(case when kind='result' then 1 end) FROM links JOIN members ON id=member WHERE project=?", p.Name).Scan(&annotations, &results)
	if err != nil {
		return nil, err
	}
	return p.resume(resultRow{"name": p.Name, "files": files, "versions": versions, "contents": hashes, "annotations": annotations, "results": results})
}

func (p *analysisProject) register() (resultRow, error) {
	path, err := p.in.scope.resolve(p.ctx, p.req, p.in.FilePath)
	if err != nil {
		return nil, err
	}
	if !commonAllowAnnotationPath(path) {
		return nil, fmt.Errorf("binary symlink not allowed")
	}
	pathKey, err := p.in.scope.stored(path)
	if err != nil {
		return nil, err
	}
	in := AnalyzeInput{FilePath: path, scope: p.in.scope}
	if p.in.AnnotationsPath == "" {
		var previous string
		err = p.db.QueryRowContext(p.ctx, "SELECT notes FROM members WHERE project=? AND path=? ORDER BY id DESC LIMIT 1", p.Name, pathKey).Scan(&previous)
		if err != nil && err != sql.ErrNoRows {
			return nil, err
		}
		def, err := annotationsPath(in)
		if err != nil {
			return nil, err
		}
		if previous != "" {
			resolved, err := p.in.scope.restore(previous)
			if err != nil {
				return nil, err
			}
			if resolved != def {
				in.AnnotationsPath = resolved
			}
		}
	}
	if p.in.AnnotationsPath != "" {
		in.AnnotationsPath, err = p.in.scope.resolve(p.ctx, p.req, p.in.AnnotationsPath)
		if err != nil {
			return nil, err
		}
	}
	notes, err := annotationsPath(in)
	if err != nil {
		return nil, err
	}
	notes, err = p.in.scope.stored(notes)
	if err != nil {
		return nil, err
	}
	before := fileIdentity(path)
	s, err := openAnnotations(p.ctx, in, false)
	if err != nil {
		return nil, err
	}
	var digest string
	if s != nil {
		defer s.db.Close()
		digest = s.hash
	} else {
		digest, err = binarySHA256(p.ctx, path)
		if err != nil {
			return nil, err
		}
	}
	if p.Parent != 0 {
		if _, err = p.member(p.Parent); err != nil {
			return nil, err
		}
	}
	tx, err := p.db.BeginTx(p.ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var id, parent int64
	var hash, oldNotes string
	err = tx.QueryRowContext(p.ctx, "SELECT id,digest,notes,parent FROM members WHERE project=? AND path=? ORDER BY id DESC LIMIT 1", p.Name, pathKey).Scan(&id, &hash, &oldNotes, &parent)
	if err != nil && err != sql.ErrNoRows {
		return nil, err
	}
	duplicate := hash == digest && notes == oldNotes
	if duplicate && p.Parent != 0 && parent != p.Parent {
		return nil, fmt.Errorf("existing member has a different parent")
	}
	if !duplicate {
		parent = id
		if p.Parent != 0 {
			parent = p.Parent
		}
		if err = tx.QueryRowContext(p.ctx, "INSERT INTO members(project,path,digest,notes,parent) VALUES(?,?,?,?,?) RETURNING id", p.Name, pathKey, digest, notes, parent).Scan(&id); err != nil {
			return nil, err
		}
	}
	if _, err = tx.ExecContext(p.ctx, "DELETE FROM links WHERE member=?", id); err != nil {
		return nil, err
	}
	put := func(kind, key string, data any) error {
		raw, err := json.Marshal(data)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(p.ctx, "INSERT INTO links VALUES(?,?,?,?)", id, kind, key, string(raw))
		return err
	}
	if s != nil {
		rows, err := s.db.QueryContext(p.ctx, "SELECT "+s.columns()+" FROM analysis_annotations WHERE binary_sha256=?", digest)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			a, err := scanAnnotation(rows)
			if err != nil {
				return nil, err
			}
			if err = put("annotation", a.ID, a); err != nil {
				return nil, err
			}
		}
		if err = rows.Err(); err != nil {
			return nil, err
		}
	}
	dir, err := p.in.scope.archiveDir(path, "result")
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".atrows") {
			continue
		}
		archive := filepath.Join(dir, entry.Name())
		before, err := entry.Info()
		if err != nil {
			return nil, err
		}
		h, err := readArchive(archive, nil)
		if err != nil || h.Kind != "result" || h.Digest != digest {
			continue
		}
		hash, err := binarySHA256(p.ctx, archive)
		if err != nil {
			return nil, err
		}
		after, err := os.Stat(archive)
		if err != nil || !os.SameFile(before, after) || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
			return nil, fmt.Errorf("saved result changed during registration, retry")
		}
		link := projectResult{Name: h.Name, Operation: h.Operation, Rows: h.Count, Partial: h.Partial, SHA256: digest, SecondSHA256: h.SecondDigest, ArchiveSHA256: hash}
		if err = put("result", h.Name, link); err != nil {
			return nil, err
		}
	}
	if before == "" || before != fileIdentity(path) {
		return nil, fmt.Errorf("file changed during registration")
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return resultRow{"member": id, "parent": parent, "sha256": digest, "duplicate": duplicate}, nil
}

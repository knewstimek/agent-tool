package analyze

import (
	"agent-tool/common"
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type StoreOptions struct {
	Action string `json:"action" jsonschema:"list, name, save, load, delete or export."`
	Name   string `json:"name,omitempty"`
	Kind   string `json:"kind,omitempty" jsonschema:"result (default) or layout."`
	Output string `json:"output,omitempty" jsonschema:"New .csv or .jsonl path for export."`
}

const archiveVersion = 1

type archiveHeader struct {
	Version                       int
	Name, Kind, Operation, Format string
	Digest, SecondDigest          string
	Count, Bytes, Matched         int
	Partial, Queried              bool
	Base                          uint64
	Mapped                        bool
}
type archiveBody struct {
	Layout *PERead           `json:",omitempty"`
	Rows   []json.RawMessage `json:",omitempty"`
}

var archiveLock sync.Mutex

func (s storageScope) archiveDir(path, kind string) (string, error) {
	root := s.dir()
	if s == globalStorage {
		base, err := os.UserConfigDir()
		if err != nil {
			return "", err
		}
		root = filepath.Join(base, "agent-tool", "saved")
	}
	var dir string
	if kind == "layout" {
		dir = filepath.Join(root, "layouts")
	} else {
		abs, err := filepath.Abs(path)
		if err != nil {
			return "", err
		}
		key, err := s.stored(abs)
		if err != nil {
			return "", err
		}
		dir = filepath.Join(root, "results", fmt.Sprintf("%x", sha256.Sum256([]byte(key))))
	}
	if s != globalStorage && !commonAllowAnnotationPath(dir) {
		return "", fmt.Errorf("local archive symlink not allowed")
	}
	return dir, nil
}
func (s storageScope) archiveFile(path, kind, name string) (string, error) {
	if len(name) > 128 || strings.TrimSpace(name) == "" || strings.ContainsAny(name, "\r\n\x00") {
		return "", fmt.Errorf("provide a name of 1-128 bytes")
	}
	dir, err := s.archiveDir(path, kind)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, fmt.Sprintf("%x.atrows", sha256.Sum256([]byte(name)))), nil
}
func sourceDigest(path string) (string, error) {
	if path == "" {
		return "", nil
	}
	before := fileIdentity(path)
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err = io.Copy(h, f); err != nil {
		return "", err
	}
	if before == "" || before != fileIdentity(path) {
		return "", fmt.Errorf("file changed while hashing")
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}
func writeNew(path string, write func(io.Writer) error) error {
	if err := common.CheckDangerousPath(path); err != nil {
		return err
	}
	if err := common.CheckWindowsReserved(path); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		if !ok {
			f.Close()
			os.Remove(path)
		}
	}()
	buf := bufio.NewWriter(f)
	if err = write(buf); err != nil {
		return err
	}
	if err = buf.Flush(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	ok = true
	return nil
}
func readArchive(path string, body *archiveBody) (archiveHeader, error) {
	var h archiveHeader
	info, err := os.Lstat(path)
	if err != nil {
		return h, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxViewBytes+65536 {
		return h, fmt.Errorf("invalid saved file")
	}
	file, err := os.Open(path)
	if err != nil {
		return h, err
	}
	defer file.Close()
	reader := bufio.NewReader(file)
	b, err := reader.ReadSlice('\n')
	if err != nil || json.Unmarshal(b, &h) != nil || h.Version != archiveVersion {
		return h, fmt.Errorf("incompatible saved format")
	}
	if body != nil {
		d := json.NewDecoder(io.LimitReader(reader, maxViewBytes+65536))
		d.DisallowUnknownFields()
		if err = d.Decode(body); err != nil {
			return h, err
		}
		if d.Decode(new(any)) != io.EOF {
			return h, fmt.Errorf("trailing archive data")
		}
	}
	return h, nil
}

func (s storageScope) loadLayout(name string) (PERead, error) {
	path, err := s.archiveFile("", "layout", name)
	if err != nil {
		return PERead{}, err
	}
	var body archiveBody
	header, err := readArchive(path, &body)
	if err != nil {
		return PERead{}, err
	}
	if header.Kind != "layout" || header.Name != name || body.Layout == nil {
		return PERead{}, fmt.Errorf("invalid layout archive")
	}
	if err := validateLayout(*body.Layout); err != nil {
		return PERead{}, err
	}
	return *body.Layout, nil
}
func validateLayout(q PERead) error {
	if q.SavedLayout != "" || q.Offset != nil || q.VA != "" || q.RVA != "" || q.Count != 0 || q.Nonzero || q.Layout != "" {
		return fmt.Errorf("save only fields or types and optional stride")
	}
	_, err := compilePERecord(q, map[string]peRecord{})
	return err
}
func expandStoredLayouts(in *AnalyzeInput) error {
	var layouts map[string]PERead
	for i, r := range in.Reads {
		if r.SavedLayout == "" {
			continue
		}
		if r.Fields != nil || r.Types != "" || r.Stride != 0 || r.Layout != "" {
			return fmt.Errorf("saved_layout replaces fields, types, layout and stride")
		}
		if layouts == nil {
			layouts = map[string]PERead{}
			in.Reads = append([]PERead(nil), in.Reads...)
		}
		l, ok := layouts[r.SavedLayout]
		if !ok {
			var err error
			l, err = in.scope.loadLayout(r.SavedLayout)
			if err != nil {
				return err
			}
			layouts[r.SavedLayout] = l
		}
		in.Reads[i].Fields = l.Fields
		in.Reads[i].Types = l.Types
		in.Reads[i].Stride = l.Stride
	}
	return nil
}
func storeResponse(in AnalyzeInput, value any) (string, error) {
	b, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	if len(b) > in.MaxOutputChars {
		return "", fmt.Errorf("increase max_output_chars or reduce max_results")
	}
	return string(b), nil
}
func rowByteSize(v *analysisView) int {
	size := 0
	for _, row := range v.rows {
		size += len(row)
	}
	return size
}

func listArchives(owner *mcp.ServerSession, in AnalyzeInput) (string, error) {
	var rows []resultRow
	key := resultIdentity(in.FilePath)
	savedViews.Lock()
	views := append([]*analysisView(nil), savedViews.list...)
	savedViews.Unlock()
	for _, v := range views {
		if v.scope != in.scope || v.owner != owner || v.identity != key {
			continue
		}
		rows = append(rows, resultRow{"kind": "result", "name": v.name, "operation": v.op, "result_id": v.id, "rows": len(v.rows), "bytes": rowByteSize(v), "partial": v.partial, "status": "session"})
	}
	digest := ""
	for _, kind := range []string{"result", "layout"} {
		dir, err := in.scope.archiveDir(in.FilePath, kind)
		if err != nil {
			return "", err
		}
		entries, err := os.ReadDir(dir)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return "", err
		}
		for _, entry := range entries {
			if !strings.HasSuffix(entry.Name(), ".atrows") {
				continue
			}
			h, e := readArchive(filepath.Join(dir, entry.Name()), nil)
			if e != nil {
				rows = append(rows, resultRow{"kind": kind, "status": "unreadable"})
				continue
			}
			status := "saved"
			if kind == "result" {
				if key == "" {
					status = "missing_source"
				} else if digest == "" {
					digest, err = sourceDigest(in.FilePath)
					if err != nil {
						return "", err
					}
				}
				if key != "" && digest != h.Digest {
					status = "stale"
				} else if key != "" && h.SecondDigest != "" {
					status = "check_second_on_load"
				}
			}
			rows = append(rows, resultRow{"kind": kind, "name": h.Name, "operation": h.Operation, "rows": h.Count, "bytes": h.Bytes, "partial": h.Partial, "status": status})
		}
	}
	if rows == nil {
		rows = []resultRow{}
	}
	start := min(len(rows), in.ResultOffset)
	end := len(rows)
	if in.MaxResults > 0 {
		end = start + min(end-start, in.MaxResults)
	}
	res := resultRow{"total": len(rows), "rows": rows[start:end]}
	if end < len(rows) {
		res["next_offset"] = end
	}
	return storeResponse(in, res)
}

func manageResults(owner *mcp.ServerSession, in AnalyzeInput) (string, error) {
	archiveLock.Lock()
	defer archiveLock.Unlock()
	o := *in.Store
	if o.Kind == "" {
		o.Kind = "result"
	}
	if o.Kind != "result" && o.Kind != "layout" {
		return "", fmt.Errorf("choose result or layout")
	}
	if in.FromResult != "" || in.ResultOptions != nil || in.ResultIndex != 0 {
		return "", fmt.Errorf("use a saved result_id with result_store")
	}
	if o.Action == "list" {
		return listArchives(owner, in)
	}
	if o.Action == "export" {
		v, err := in.scope.lookupView(in.ResultID, owner, in.FilePath)
		if err != nil {
			return "", err
		}
		return exportAnalysis(v, in)
	}
	if o.Action == "name" || o.Action == "delete" && in.ResultID != "" {
		if o.Kind != "result" || o.Action == "delete" && o.Name != "" {
			return "", fmt.Errorf("select only result_id for a session result")
		}
		if o.Action == "name" {
			if _, err := in.scope.archiveFile(in.FilePath, "result", o.Name); err != nil {
				return "", err
			}
		}
		v, err := in.scope.lookupView(in.ResultID, owner, in.FilePath)
		if err != nil {
			return "", err
		}
		savedViews.Lock()
		defer savedViews.Unlock()
		for i, current := range savedViews.list {
			if current != v {
				continue
			}
			if o.Action == "name" {
				copyView := *v
				copyView.name = o.Name
				savedViews.list[i] = &copyView
			} else {
				copy(savedViews.list[i:], savedViews.list[i+1:])
				last := len(savedViews.list) - 1
				savedViews.list[last] = nil
				savedViews.list = savedViews.list[:last]
			}
			return storeResponse(in, resultRow{"action": o.Action, "result_id": v.id, "ok": true})
		}
		return "", fmt.Errorf("result expired")
	}
	path, err := in.scope.archiveFile(in.FilePath, o.Kind, o.Name)
	if err != nil {
		return "", err
	}
	switch o.Action {
	case "save":
		h := archiveHeader{Version: archiveVersion, Kind: o.Kind, Name: o.Name}
		var b archiveBody
		if o.Kind == "layout" {
			if len(in.Reads) != 1 || in.ResultID != "" {
				return "", fmt.Errorf("supply a single address-free read")
			}
			if err := validateLayout(in.Reads[0]); err != nil {
				return "", err
			}
			b.Layout = &in.Reads[0]
			raw, _ := json.Marshal(b.Layout)
			h.Bytes = len(raw)
		} else {
			v, err := in.scope.lookupView(in.ResultID, owner, in.FilePath)
			if err != nil {
				return "", err
			}
			h.Digest, err = sourceDigest(in.FilePath)
			if err != nil {
				return "", err
			}
			h.SecondDigest, err = sourceDigest(v.second)
			if err != nil {
				return "", err
			}
			if !v.matchesSource(in.FilePath) {
				return "", fmt.Errorf("source changed")
			}
			h.Operation = v.op
			h.Format = v.format
			h.Count = len(v.rows)
			h.Bytes = rowByteSize(v)
			h.Base = v.base
			h.Mapped = v.mapped
			h.Partial = v.partial
			h.Queried = v.queried
			h.Matched = v.matched
			b.Rows = v.rows
		}
		if err := in.scope.init(); err != nil {
			return "", err
		}
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return "", err
		}
		err = writeNew(path, func(w io.Writer) error {
			enc := json.NewEncoder(w)
			if err := enc.Encode(h); err != nil {
				return err
			}
			return enc.Encode(b)
		})
		if err != nil {
			return "", err
		}
		return storeResponse(in, resultRow{"saved": o.Name, "kind": o.Kind})
	case "delete":
		h, err := readArchive(path, nil)
		if err != nil {
			return "", err
		}
		if h.Name != o.Name || h.Kind != o.Kind {
			return "", fmt.Errorf("saved item mismatch")
		}
		if err := os.Remove(path); err != nil {
			return "", err
		}
		return storeResponse(in, resultRow{"deleted": o.Name, "kind": o.Kind})
	case "load":
		if in.ResultID != "" {
			return "", fmt.Errorf("load takes name instead of result_id")
		}
		if o.Kind == "layout" {
			layout, err := in.scope.loadLayout(o.Name)
			if err != nil {
				return "", err
			}
			return storeResponse(in, resultRow{"layout": layout, "name": o.Name})
		}
		var b archiveBody
		h, err := readArchive(path, &b)
		if err != nil {
			return "", err
		}
		if h.Name != o.Name || h.Kind != o.Kind || len(b.Rows) != h.Count || !validOperations[h.Operation] {
			return "", fmt.Errorf("incompatible result metadata")
		}
		if h.SecondDigest != "" && in.FilePathB == "" {
			return "", fmt.Errorf("supply file_path_b to verify both sources")
		}
		v := &analysisView{scope: in.scope, owner: owner, name: o.Name, identity: resultIdentity(in.FilePath), op: h.Operation, format: h.Format, base: h.Base, mapped: h.Mapped, partial: h.Partial, matched: h.Matched, queried: h.Queried, native: true, second: in.FilePathB}
		if v.second != "" {
			v.secondIdentity = resultIdentity(v.second)
		}
		digest, err := sourceDigest(in.FilePath)
		if err != nil {
			return "", err
		}
		other, err := sourceDigest(v.second)
		if err != nil {
			return "", err
		}
		if digest != h.Digest || other != h.SecondDigest {
			return "", fmt.Errorf("source changed, rerun analysis")
		}
		for _, raw := range b.Rows {
			var row resultRow
			d := json.NewDecoder(bytes.NewReader(raw))
			d.UseNumber()
			if err := d.Decode(&row); err != nil || row == nil {
				return "", fmt.Errorf("invalid stored row")
			}
			v.add(row)
		}
		if err := v.finish("", in); err != nil {
			return "", err
		}
		res, out, err := v.respond(in)
		if err != nil {
			return "", err
		}
		if res.IsError {
			return "", fmt.Errorf("%s", out.Result)
		}
		return out.Result, nil
	default:
		return "", fmt.Errorf("unknown store action")
	}
}

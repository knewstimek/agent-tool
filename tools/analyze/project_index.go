package analyze

import (
	"crypto/sha256"
	"database/sql"
	"debug/pe"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/arch/x86/x86asm"
)

const indexSchema = `
CREATE TABLE IF NOT EXISTS chunks(member INTEGER,start INTEGER,digest TEXT,PRIMARY KEY(member,start));
CREATE TABLE IF NOT EXISTS index_state(member INTEGER PRIMARY KEY, engine TEXT, symbols TEXT, minlen INTEGER, summary TEXT);
CREATE TABLE IF NOT EXISTS items(member INTEGER NOT NULL,kind TEXT NOT NULL,key TEXT NOT NULL,body TEXT NOT NULL,PRIMARY KEY(member,kind,key));
CREATE TABLE IF NOT EXISTS function_cache(project TEXT,engine TEXT,digest TEXT,body TEXT,PRIMARY KEY(project,engine,digest));
`

type functionFacts struct {
	Instructions int     `json:"instructions"`
	Calls        []int64 `json:"calls,omitempty"`
}

func functionDigest(arch string, data []byte) string {
	h := sha256.New()
	io.WriteString(h, arch)
	h.Write(data)
	return fmt.Sprintf("%x", h.Sum(nil))
}
func measureFunction(arch string, data []byte) functionFacts {
	var facts functionFacts
	if arch != "x64" && arch != "x86" {
		return facts
	}
	mode := 32
	if arch == "x64" {
		mode = 64
	}
	for i := 0; i < len(data); {
		inst, err := x86asm.Decode(data[i:], mode)
		if err != nil || inst.Len == 0 {
			i++
			continue
		}
		i += inst.Len
		facts.Instructions++
		if rel, ok := inst.Args[0].(x86asm.Rel); ok && inst.Op == x86asm.CALL {
			facts.Calls = append(facts.Calls, int64(i)+int64(rel))
		}
	}
	return facts
}

func (p *analysisProject) index() (resultRow, error) {
	m, err := p.member(p.Member)
	if err != nil {
		return nil, err
	}
	if p.Action == "lookup" {
		var summary string
		if err = p.db.QueryRowContext(p.ctx, "SELECT summary FROM index_state WHERE member=?", m.ID).Scan(&summary); err != nil {
			return nil, fmt.Errorf("index this member first")
		}
		p.metrics["cache_hit"] = true
		return p.page("SELECT json_object('kind',kind,'key',key,'data',json(body)) FROM items WHERE member=? AND (?='' OR kind=?) AND (instr(lower(body),lower(?))>0 OR instr(lower(key),lower(?))>0) ORDER BY kind,key", m.ID, p.Kind, p.Kind, p.Query, p.Query)
	}
	if p.Action == "clear_index" {
		tx, err := p.db.BeginTx(p.ctx, nil)
		if err != nil {
			return nil, err
		}
		defer tx.Rollback()
		for _, table := range []string{"items", "index_state", "chunks"} {
			if _, err = tx.ExecContext(p.ctx, "DELETE FROM "+table+" WHERE member=?", m.ID); err != nil {
				return nil, err
			}
		}
		if _, err = tx.ExecContext(p.ctx, "DELETE FROM function_cache WHERE project=? AND digest NOT IN (SELECT json_extract(body,'$.digest') FROM items JOIN members ON members.id=items.member WHERE members.project=? AND kind='function')", p.Name, p.Name); err != nil {
			return nil, err
		}
		return resultRow{"cleared": m.ID}, tx.Commit()
	}
	return p.ensureIndex(m)
}

func (p *analysisProject) indexSettings(m projectMember) (string, string, error) {
	path := p.Symbols
	if path == "none" {
		return path, path, nil
	}
	if path == "" {
		path = strings.TrimSuffix(m.Path, filepath.Ext(m.Path)) + ".pdb"
		if _, err := os.Stat(path); os.IsNotExist(err) {
			return "none", "none", nil
		}
	} else {
		var err error
		path, err = p.in.scope.resolve(p.ctx, p.req, path)
		if err != nil {
			return "", "", err
		}
	}
	if !commonAllowAnnotationPath(path) {
		return "", "", fmt.Errorf("symbol symlink not allowed")
	}
	digest, err := binarySHA256(p.ctx, path)
	return path, digest, err
}
func (p *analysisProject) ensureIndex(m projectMember) (resultRow, error) {
	start := time.Now()
	if !commonAllowAnnotationPath(m.Path) {
		return nil, fmt.Errorf("binary symlink not allowed")
	}
	identity := fileIdentity(m.Path)
	hash, err := binarySHA256(p.ctx, m.Path)
	if err != nil {
		return nil, err
	}
	if hash != m.Hash {
		return nil, fmt.Errorf("source changed, register the new version")
	}
	tx, err := p.db.BeginTx(p.ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var oldEngine, oldSymbols, summary string
	var oldMin int
	err = tx.QueryRowContext(p.ctx, "SELECT engine,symbols,minlen,summary FROM index_state WHERE member=?", m.ID).Scan(&oldEngine, &oldSymbols, &oldMin, &summary)
	if err != nil && err != sql.ErrNoRows {
		return nil, err
	}
	var previous resultRow
	if err == nil {
		if err = json.Unmarshal([]byte(summary), &previous); err != nil {
			return nil, err
		}
	}
	minlen := p.MinLength
	label := strings.ToLower(strings.TrimSpace(p.in.Encoding))
	if p.Action == "batch" && previous != nil {
		if minlen == 0 {
			minlen = oldMin
		}
		if label == "" {
			label, _ = previous["encoding"].(string)
		}
		if p.Symbols == "" {
			p.Symbols, _ = previous["symbol_source"].(string)
			if p.Symbols == "" && oldSymbols == "none" && previous["encoding"] == nil {
				p.Symbols = "none"
			}
		}
	}
	if minlen == 0 {
		minlen = 4
	}
	if minlen < 1 || minlen > 4096 {
		return nil, fmt.Errorf("min_length must be 1-4096")
	}
	if label == "" {
		label = "ascii"
	}
	codecs, label, err := projectCharsets(label)
	if err != nil {
		return nil, err
	}
	pdb, sym, err := p.indexSettings(m)
	if err != nil {
		return nil, err
	}
	engine := "p4:" + toolIdentity()
	same := oldEngine == engine && !p.Rebuild
	sameStrings := same && oldMin == minlen && previous["encoding"] == label
	p.metrics["source_load_us"] = time.Since(start).Microseconds()
	symbolSource := ""
	if p.Symbols != "" {
		symbolSource = pdb
		if pdb != "none" {
			symbolSource, err = p.in.scope.stored(pdb)
			if err != nil {
				return nil, err
			}
		}
	}
	previousSource, _ := previous["symbol_source"].(string)
	if sameStrings && oldSymbols == sym && previousSource == symbolSource {
		p.metrics["cache_hit"] = true
		p.metrics["storage_bytes"] = previous["bytes"]
		p.metrics["computed_functions"] = 0
		return previous, nil
	}
	writer, err := tx.PrepareContext(p.ctx, "INSERT INTO items(member,kind,key,body) VALUES(?,?,?,?)")
	if err != nil {
		return nil, err
	}
	defer writer.Close()
	put := func(kind, key string, value any) error {
		data, err := json.Marshal(value)
		if err != nil {
			return err
		}
		_, err = writer.ExecContext(p.ctx, m.ID, kind, key, string(data))
		return err
	}
	if !sameStrings {
		if _, err = tx.ExecContext(p.ctx, "DELETE FROM items WHERE member=? AND kind='string'", m.ID); err != nil {
			return nil, err
		}
		if _, err = tx.ExecContext(p.ctx, "DELETE FROM chunks WHERE member=?", m.ID); err != nil {
			return nil, err
		}
		for _, codec := range codecs {
			if codec.name == "ascii" {
				err = p.indexProjectStrings(tx, m, engine, minlen, put)
			} else {
				err = p.indexEncodedStrings(m, codec, minlen, put)
			}
			if err != nil {
				return nil, err
			}
		}
	}
	if !same || oldSymbols != sym {
		if _, err = tx.ExecContext(p.ctx, "DELETE FROM items WHERE member=? AND kind<>'string'", m.ID); err != nil {
			return nil, err
		}
		if err = p.indexCode(tx, m, pdb, engine, put); err != nil {
			return nil, err
		}
		if err = p.resolveDependencies(tx, m, engine); err != nil {
			return nil, err
		}
	}
	result := resultRow{"member": m.ID, "sha256": m.Hash, "encoding": label, "min_length": minlen}
	if symbolSource != "" {
		result["symbol_source"] = symbolSource
	}
	rows, err := tx.QueryContext(p.ctx, "SELECT kind,count(*),sum(length(CAST(body AS BLOB))) FROM items WHERE member=? GROUP BY kind", m.ID)
	if err != nil {
		return nil, err
	}
	counts := map[string]int{}
	bytes := 0
	for rows.Next() {
		var key string
		var n, size int
		if err = rows.Scan(&key, &n, &size); err != nil {
			rows.Close()
			return nil, err
		}
		counts[key] = n
		bytes += size
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	result["counts"] = counts
	result["bytes"] = bytes
	p.metrics["storage_bytes"] = bytes
	data, _ := json.Marshal(result)
	if identity != fileIdentity(m.Path) {
		return nil, fmt.Errorf("file changed during index")
	}
	if _, err = tx.ExecContext(p.ctx, "INSERT OR REPLACE INTO index_state VALUES(?,?,?,?,?)", m.ID, engine, sym, minlen, string(data)); err != nil {
		return nil, err
	}
	return result, tx.Commit()
}

type projectPut func(kind, key string, value any) error

func (p *analysisProject) indexProjectStrings(tx *sql.Tx, m projectMember, engine string, minLen int, put projectPut) error {
	file, err := os.Open(m.Path)
	if err != nil {
		return err
	}
	defer file.Close()
	buf := make([]byte, 128<<10)
	var offset, start int64
	var run indexedRun
	flush := func() error {
		if offset-start >= int64(minLen) {
			if err := run.emit(put, "ascii", start, offset); err != nil {
				return err
			}
		}
		run.reset()
		return nil
	}
	for {
		if err := p.ctx.Err(); err != nil {
			return err
		}
		n, err := io.ReadFull(file, buf)
		if err == io.ErrUnexpectedEOF {
			err = io.EOF
		}
		if n > 0 && start == offset && (buf[n-1] < 32 || buf[n-1] > 126) {
			hash := functionDigest("ascii", buf[:n])
			if _, e := tx.ExecContext(p.ctx, "INSERT INTO chunks VALUES(?,?,?)", m.ID, offset, hash); e != nil {
				return e
			}
			if m.Parent != 0 && !p.Rebuild {
				var hit int
				e := tx.QueryRowContext(p.ctx, "SELECT 1 FROM chunks JOIN index_state USING(member) WHERE member=? AND start=? AND digest=? AND engine=? AND minlen=?", m.Parent, offset, hash, engine, minLen).Scan(&hit)
				if e != nil && e != sql.ErrNoRows {
					return e
				}
				if hit == 1 {
					_, e = tx.ExecContext(p.ctx, "INSERT INTO items SELECT ?,kind,key,body FROM items WHERE member=? AND kind='string' AND length(key)=16 AND key>=? AND key<?", m.ID, m.Parent, fmt.Sprintf("%016x", offset), fmt.Sprintf("%016x", offset+int64(n)))
					if e != nil {
						return e
					}
					restored, _ := p.metrics["reused_string_bytes"].(int)
					p.metrics["reused_string_bytes"] = restored + n
					offset += int64(n)
					start = offset
					if err == io.EOF {
						return nil
					}
					continue
				}
			}
		}
		for _, c := range buf[:n] {
			if c >= 32 && c <= 126 {
				run.addASCII(c)
			} else {
				if err := flush(); err != nil {
					return err
				}
				start = offset + 1
			}
			offset++
		}
		if err == io.EOF {
			return flush()
		}
		if err != nil {
			return err
		}
	}
}

func (p *analysisProject) indexCode(tx *sql.Tx, m projectMember, pdb, engine string, put projectPut) error {
	bin, err := cgOpenBinaryPDB(m.Path, false)
	if err != nil {
		image, peErr := pe.Open(m.Path)
		if peErr != nil {
			return put("format", "unknown", resultRow{"format": "unknown", "diagnostic": err.Error()})
		}
		defer image.Close()
		base := peImageBase(image)
		bin = &cgBinary{format: "PE", imageBase: base, arch: "unknown", imports: peImports(image, base, "")}
	}
	if bin.closer != nil {
		defer bin.closer()
	}
	if bin.symbols == nil {
		bin.symbols = map[uint64]string{}
	}
	debug, debugErr := openDebugInfo(m.Path, pdb, false)
	if debugErr == nil {
		for va, name := range debug.functionNames() {
			bin.symbols[va] = name
		}
		for name, ref := range debug.typeIndex().refs {
			if err = put("type", name, resultRow{"name": name, "source": debug.kind(), "ref": fmt.Sprint(ref.ref), "alias": ref.alias}); err != nil {
				return err
			}
		}
	}
	meta := resultRow{"format": bin.format, "arch": bin.arch, "base": fmt.Sprintf("%#x", bin.imageBase)}
	if debugErr != nil {
		meta["debug"] = debugErr.Error()
	}
	if err = put("format", "image", meta); err != nil {
		return err
	}
	for va, name := range bin.symbols {
		if err = put("symbol", fmt.Sprintf("%016x", va), resultRow{"va": fmt.Sprintf("%#x", va), "name": name}); err != nil {
			return err
		}
	}
	if err = indexLibraries(bin, m.Path, put); err != nil {
		return err
	}
	for va, imp := range bin.imports {
		if err = put("import", fmt.Sprintf("%016x", va), resultRow{"va": fmt.Sprintf("%#x", va), "name": imp.display(), "dll": imp.dll}); err != nil {
			return err
		}
	}
	fetch, err := tx.PrepareContext(p.ctx, "SELECT body FROM function_cache WHERE project=? AND engine=? AND digest=?")
	if err != nil {
		return err
	}
	defer fetch.Close()
	insert, err := tx.PrepareContext(p.ctx, "INSERT OR REPLACE INTO function_cache VALUES(?,?,?,?)")
	if err != nil {
		return err
	}
	defer insert.Close()
	reused, computed := 0, 0
	for _, fn := range bin.funcTable {
		if fn.end <= fn.begin {
			continue
		}
		var data []byte
		for _, sec := range bin.execSections {
			if fn.begin < sec.rva || uint64(fn.begin-sec.rva) >= uint64(len(sec.data)) {
				continue
			}
			data = sec.data[fn.begin-sec.rva : min(int(fn.end-sec.rva), len(sec.data))]
			break
		}
		if len(data) == 0 {
			continue
		}
		digest := functionDigest(bin.arch, data)
		var facts functionFacts
		var raw string
		err = fetch.QueryRowContext(p.ctx, p.Name, engine, digest).Scan(&raw)
		if err != nil && err != sql.ErrNoRows {
			return err
		}
		if !p.Rebuild && err == nil && json.Unmarshal([]byte(raw), &facts) == nil {
			reused++
		} else {
			computed++
			facts = measureFunction(bin.arch, data)
			encoded, _ := json.Marshal(facts)
			if _, err = insert.ExecContext(p.ctx, p.Name, engine, digest, string(encoded)); err != nil {
				return err
			}
		}
		va := bin.imageBase + uint64(fn.begin)
		key := fmt.Sprintf("%08x", fn.begin)
		info := resultRow{"name": bin.symbols[va], "va": fmt.Sprintf("%#x", va), "rva": fmt.Sprintf("%#x", fn.begin), "digest": digest, "size": len(data), "instructions": facts.Instructions, "exact": fn.exact}
		if err = put("function", key, info); err != nil {
			return err
		}
		for i, rel := range facts.Calls {
			target := va + uint64(rel)
			if err = put("reference", fmt.Sprintf("%s/%08d", key, i), resultRow{"source": key, "target": fmt.Sprintf("%08x", target-bin.imageBase), "target_va": fmt.Sprintf("%#x", target), "name": bin.symbols[target]}); err != nil {
				return err
			}
		}
	}
	p.metrics["reused_functions"] = reused
	p.metrics["computed_functions"] = computed
	return nil
}

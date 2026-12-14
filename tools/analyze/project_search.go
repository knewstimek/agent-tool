package analyze

import "encoding/json"

func (p *analysisProject) search() (resultRow, error) {
	if p.Action == "tasks" {
		return p.page(`SELECT body FROM latest_records WHERE project=? AND kind='task' AND json_extract(body,'$.record.state')='open' AND (?=0 OR member=?) ORDER BY seq DESC`, p.Name, p.Member, p.Member)
	}
	if p.Action == "timeline" {
		return p.page(`SELECT body FROM records WHERE project=? AND kind IN ('progress','task') AND (?=0 OR member=?) AND (?='' OR json_extract(body,'$.record.session')=?) ORDER BY seq DESC`, p.Name, p.Member, p.Member, p.Query, p.Query)
	}
	return p.page(`WITH scope AS (SELECT * FROM members WHERE project=? AND (?=0 OR id=?)),
 hits(member,kind,key,body) AS (
 SELECT id,'file',path,json_object('sha256',digest,'parent',parent,'path',path) FROM scope
 UNION ALL SELECT member,kind,key,body FROM links JOIN scope ON scope.id=member
 UNION ALL SELECT member,kind,key,body FROM latest_records JOIN scope ON scope.id=member
 UNION ALL SELECT member,kind,key,body FROM items JOIN scope ON scope.id=member
 )
 SELECT json_object('member',member,'kind',kind,'key',key,'data',json(body))
 FROM hits WHERE (?='' OR kind=?) AND (instr(lower(key),lower(?))>0 OR instr(lower(body),lower(?))>0)
 ORDER BY member DESC,kind,key`, p.Name, p.Member, p.Member, p.Kind, p.Kind, p.Query, p.Query)
}

func (p *analysisProject) resume(summary resultRow) (resultRow, error) {
	var facts, hypotheses, types, tasks, names, indexed, functions int
	err := p.db.QueryRowContext(p.ctx, `SELECT count(*) FILTER(WHERE kind='finding' AND json_extract(body,'$.record.state')='fact'),
 count(*) FILTER(WHERE kind='finding' AND json_extract(body,'$.record.state')='hypothesis'),
 count(*) FILTER(WHERE kind IN ('enum','struct')),
 count(*) FILTER(WHERE kind='task' AND json_extract(body,'$.record.state')='open') FROM latest_records WHERE project=?`, p.Name).Scan(&facts, &hypotheses, &types, &tasks)
	if err != nil {
		return nil, err
	}
	err = p.db.QueryRowContext(p.ctx, `SELECT count(distinct key) FROM links JOIN members ON members.id=member WHERE project=? AND kind='annotation' AND coalesce(json_extract(body,'$.label'),'')<>''`, p.Name).Scan(&names)
	if err != nil {
		return nil, err
	}
	err = p.db.QueryRowContext(p.ctx, `SELECT count(*),coalesce(sum(json_extract(summary,'$.counts.function')),0) FROM index_state JOIN members ON members.id=member WHERE project=?`, p.Name).Scan(&indexed, &functions)
	if err != nil {
		return nil, err
	}
	summary["facts"] = facts
	summary["hypotheses"] = hypotheses
	summary["types"] = types
	summary["open_tasks"] = tasks
	summary["labels"] = names
	summary["indexed_versions"] = indexed
	summary["functions"] = functions
	for _, section := range []struct {
		name, condition string
		limit           int
	}{
		{"recent", "1", 5}, {"resume", "kind='progress'", 1}, {"next_tasks", "kind='task' AND json_extract(body,'$.record.state')='open'", 3},
	} {
		rows, err := p.db.QueryContext(p.ctx, `SELECT json_object('key',key,'kind',kind,'member',member,'revision',revision,
 'session',substr(json_extract(body,'$.record.session'),1,80),
 'text',substr(json_extract(body,'$.record.text'),1,200),
 'target',substr(json_extract(body,'$.record.target'),1,120),
 'next',substr(json_extract(body,'$.record.next'),1,200)) FROM latest_records WHERE project=? AND `+section.condition+" ORDER BY seq DESC LIMIT ?", p.Name, section.limit)
		if err != nil {
			return nil, err
		}
		list := []json.RawMessage{}
		for rows.Next() {
			var raw []byte
			if err = rows.Scan(&raw); err != nil {
				rows.Close()
				return nil, err
			}
			list = append(list, json.RawMessage(raw))
		}
		if err = rows.Err(); err != nil {
			return nil, err
		}
		summary[section.name] = list
	}
	return summary, nil
}

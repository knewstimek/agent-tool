package analyze

import "database/sql"

// Calls stored by content use relative offsets. Their target names and identities
// belong to a particular image and must be checked after relocation.
func (p *analysisProject) resolveDependencies(tx *sql.Tx, m projectMember, engine string) error {
	parent := m.Parent
	if p.Rebuild {
		parent = 0
	}
	_, err := tx.ExecContext(p.ctx, `CREATE TEMP TABLE resolved AS
 SELECT r.key AS key,r.body AS body,json_extract(f.body,'$.digest') AS digest
 FROM items r LEFT JOIN items f ON f.member=r.member AND f.kind='function' AND f.key=json_extract(r.body,'$.target')
 WHERE r.member=? AND r.kind='reference'`, m.ID)
	if err != nil {
		return err
	}
	defer tx.ExecContext(p.ctx, "DROP TABLE IF EXISTS temp.resolved")
	_, err = tx.ExecContext(p.ctx, "CREATE UNIQUE INDEX temp.resolved_keys ON resolved(key)")
	if err != nil {
		return err
	}
	result, err := tx.ExecContext(p.ctx, `INSERT OR REPLACE INTO items
 SELECT ?,'reference',r.key,prior.body FROM resolved r
 JOIN items prior ON prior.member=? AND prior.kind='reference' AND prior.key=r.key
 JOIN index_state s ON s.member=prior.member AND s.engine=?
 WHERE r.digest IS json_extract(prior.body,'$.target_digest') AND json(r.body)=json_remove(prior.body,'$.target_digest')`, m.ID, parent, engine)
	if err != nil {
		return err
	}
	reuse, err := result.RowsAffected()
	if err != nil {
		return err
	}
	result, err = tx.ExecContext(p.ctx, `UPDATE items SET body=json_set(body,'$.target_digest',(SELECT digest FROM resolved WHERE resolved.key=items.key))
 WHERE member=? AND kind='reference' AND json_type(body,'$.target_digest') IS NULL`, m.ID)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	p.metrics["reused_references"] = reuse
	p.metrics["computed_references"] = n
	return err
}

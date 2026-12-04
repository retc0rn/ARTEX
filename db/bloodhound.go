package db

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

// BloodHound graph storage (tables from migration 0030). One exploration owns
// its slice of the collected AD object/relation graph; re-ingesting the same
// export upserts nodes and dedupes edges, so imports are idempotent.

// BHNode is one AD object (user, group, computer, domain, ou, gpo, container).
type BHNode struct {
	ObjectID  string          `json:"object_id"`
	Kind      string          `json:"kind"`
	Name      string          `json:"name"`
	Domain    string          `json:"domain"`
	HighValue bool            `json:"highvalue"`
	Enabled   *bool           `json:"enabled,omitempty"`
	Props     json.RawMessage `json:"props"`
}

// BHEdge is one relation; src holds the right/membership ON dst.
type BHEdge struct {
	Src  string `json:"src"`
	Dst  string `json:"dst"`
	Kind string `json:"kind"`
}

// BHNodeFilter filters QueryBHNodes. Limit is capped at 500 (0 = default 100).
type BHNodeFilter struct {
	Kind       string
	NamePrefix string
	HighValue  *bool
	Limit      int
	Offset     int
}

// BHEdgeFilter filters QueryBHEdges. Limit is capped at 500 (0 = default 100).
type BHEdgeFilter struct {
	Kind   string
	Src    string
	Dst    string
	Limit  int
	Offset int
}

func bhLimit(n int) int {
	switch {
	case n <= 0:
		return 100
	case n > 500:
		return 500
	}
	return n
}

// UpsertBHNodes batch-upserts AD objects for one exploration. The caller
// validates every field (object id token, kind whitelist, control-char-free
// text); rows are written in one transaction per batch.
func (d *DB) UpsertBHNodes(ctx context.Context, expID int64, batch []BHNode) (int, error) {
	if len(batch) == 0 {
		return 0, nil
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO bh_nodes(exploration_id,object_id,kind,name,domain,highvalue,enabled,props)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
ON CONFLICT (exploration_id, object_id, kind) DO UPDATE SET
  name=EXCLUDED.name, domain=EXCLUDED.domain, highvalue=EXCLUDED.highvalue,
  enabled=EXCLUDED.enabled, props=EXCLUDED.props`)
	if err != nil {
		return 0, err
	}
	defer stmt.Close()
	for _, n := range batch {
		props := n.Props
		if len(props) == 0 {
			props = json.RawMessage(`{}`)
		}
		if _, err := stmt.ExecContext(ctx, expID, n.ObjectID, n.Kind, n.Name, n.Domain, n.HighValue, n.Enabled, props); err != nil {
			return 0, fmt.Errorf("bh node %s: %w", n.ObjectID, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return len(batch), nil
}

// UpsertBHEdges batch-inserts relations; existing edges are kept (idempotent).
func (d *DB) UpsertBHEdges(ctx context.Context, expID int64, batch []BHEdge) (int, error) {
	if len(batch) == 0 {
		return 0, nil
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO bh_edges(exploration_id,src,dst,kind)
VALUES ($1,$2,$3,$4)
ON CONFLICT (exploration_id, src, dst, kind) DO NOTHING`)
	if err != nil {
		return 0, err
	}
	defer stmt.Close()
	for _, e := range batch {
		if _, err := stmt.ExecContext(ctx, expID, e.Src, e.Dst, e.Kind); err != nil {
			return 0, fmt.Errorf("bh edge %s->%s: %w", e.Src, e.Dst, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return len(batch), nil
}

// QueryBHNodes returns the filtered page and the total match count.
func (d *DB) QueryBHNodes(ctx context.Context, expID int64, f BHNodeFilter) ([]BHNode, int, error) {
	where := []string{"exploration_id=$1"}
	args := []any{expID}
	if f.Kind != "" {
		args = append(args, f.Kind)
		where = append(where, fmt.Sprintf("kind=$%d", len(args)))
	}
	if f.NamePrefix != "" {
		args = append(args, strings.ToLower(f.NamePrefix)+"%")
		where = append(where, fmt.Sprintf("lower(name) LIKE $%d", len(args)))
	}
	if f.HighValue != nil {
		args = append(args, *f.HighValue)
		where = append(where, fmt.Sprintf("highvalue=$%d", len(args)))
	}
	cond := strings.Join(where, " AND ")
	var total int
	if err := d.QueryRowContext(ctx, `SELECT COUNT(*) FROM bh_nodes WHERE `+cond, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	args = append(args, bhLimit(f.Limit), f.Offset)
	rows, err := d.QueryContext(ctx, `SELECT object_id,kind,name,domain,highvalue,enabled,props FROM bh_nodes
WHERE `+cond+fmt.Sprintf(` ORDER BY highvalue DESC, name LIMIT $%d OFFSET $%d`, len(args)-1, len(args)), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []BHNode
	for rows.Next() {
		var n BHNode
		if err := rows.Scan(&n.ObjectID, &n.Kind, &n.Name, &n.Domain, &n.HighValue, &n.Enabled, &n.Props); err != nil {
			return nil, 0, err
		}
		out = append(out, n)
	}
	return out, total, rows.Err()
}

// QueryBHEdges returns the filtered page and the total match count.
func (d *DB) QueryBHEdges(ctx context.Context, expID int64, f BHEdgeFilter) ([]BHEdge, int, error) {
	where := []string{"exploration_id=$1"}
	args := []any{expID}
	if f.Kind != "" {
		args = append(args, f.Kind)
		where = append(where, fmt.Sprintf("kind=$%d", len(args)))
	}
	if f.Src != "" {
		args = append(args, f.Src)
		where = append(where, fmt.Sprintf("src=$%d", len(args)))
	}
	if f.Dst != "" {
		args = append(args, f.Dst)
		where = append(where, fmt.Sprintf("dst=$%d", len(args)))
	}
	cond := strings.Join(where, " AND ")
	var total int
	if err := d.QueryRowContext(ctx, `SELECT COUNT(*) FROM bh_edges WHERE `+cond, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	args = append(args, bhLimit(f.Limit), f.Offset)
	rows, err := d.QueryContext(ctx, `SELECT src,dst,kind FROM bh_edges
WHERE `+cond+fmt.Sprintf(` ORDER BY kind, src LIMIT $%d OFFSET $%d`, len(args)-1, len(args)), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []BHEdge
	for rows.Next() {
		var e BHEdge
		if err := rows.Scan(&e.Src, &e.Dst, &e.Kind); err != nil {
			return nil, 0, err
		}
		out = append(out, e)
	}
	return out, total, rows.Err()
}

// BHStats returns per-kind node and edge counts for one exploration.
func (d *DB) BHStats(ctx context.Context, expID int64) (nodeCounts, edgeCounts map[string]int, err error) {
	nodeCounts = map[string]int{}
	edgeCounts = map[string]int{}
	rows, err := d.QueryContext(ctx, `SELECT kind, COUNT(*) FROM bh_nodes WHERE exploration_id=$1 GROUP BY kind`, expID)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var k string
		var c int
		if err := rows.Scan(&k, &c); err != nil {
			return nil, nil, err
		}
		nodeCounts[k] = c
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	rows2, err := d.QueryContext(ctx, `SELECT kind, COUNT(*) FROM bh_edges WHERE exploration_id=$1 GROUP BY kind`, expID)
	if err != nil {
		return nil, nil, err
	}
	defer rows2.Close()
	for rows2.Next() {
		var k string
		var c int
		if err := rows2.Scan(&k, &c); err != nil {
			return nil, nil, err
		}
		edgeCounts[k] = c
	}
	return nodeCounts, edgeCounts, rows2.Err()
}

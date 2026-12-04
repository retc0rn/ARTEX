package db

import (
	"encoding/json"
	"time"
)

// ScanImport is one scanner-export import into a task (WS1 §2.3): the uploaded
// file's name/size, the format it was parsed as, and the ingest counters.
type ScanImport struct {
	ID        int64           `json:"id"`
	TaskID    int64           `json:"task_id"`
	Format    string          `json:"format"`
	FileName  string          `json:"file_name"`
	FileSize  int64           `json:"file_size"`
	Counters  json.RawMessage `json:"counters"`
	Error     string          `json:"error"`
	CreatedAt time.Time       `json:"created_at"`
}

// InsertScanImport records one import (success or failure — a failed parse is
// history too, with the error in place of the counters).
func (d *DB) InsertScanImport(taskID int64, format, fileName string, fileSize int64, counters map[string]any, importErr string) (int64, error) {
	countersJSON, err := json.Marshal(counters)
	if err != nil || counters == nil {
		countersJSON = []byte("{}")
	}
	var id int64
	err = d.QueryRow(
		`INSERT INTO scan_imports (task_id, format, file_name, file_size, counters, error)
		 VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`,
		taskID, format, fileName, fileSize, string(countersJSON), importErr,
	).Scan(&id)
	return id, err
}

// ListScanImports lists a task's imports, newest first.
func (d *DB) ListScanImports(taskID int64, limit int) ([]ScanImport, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := d.Query(
		`SELECT id, task_id, format, file_name, file_size, counters, error, created_at
		 FROM scan_imports WHERE task_id=$1 ORDER BY id DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ScanImport
	for rows.Next() {
		var im ScanImport
		if err := rows.Scan(&im.ID, &im.TaskID, &im.Format, &im.FileName, &im.FileSize, &im.Counters, &im.Error, &im.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, im)
	}
	return out, rows.Err()
}

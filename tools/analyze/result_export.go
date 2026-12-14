package analyze

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strconv"
	"strings"
)

func exportAnalysis(v *analysisView, in AnalyzeInput) (string, error) {
	path := in.Store.Output
	format := strings.ToLower(filepath.Ext(path))
	if format != ".csv" && format != ".jsonl" {
		return "", fmt.Errorf("choose a new .csv or .jsonl path")
	}
	err := writeNew(path, func(w io.Writer) error {
		if format == ".jsonl" {
			enc := json.NewEncoder(w)
			for i, raw := range v.rows {
				if err := enc.Encode(resultRow{"index": i, "partial": v.partial, "row": raw}); err != nil {
					return err
				}
			}
			return nil
		}
		keys := map[string]bool{}
		for _, raw := range v.rows {
			var row map[string]json.RawMessage
			if err := json.Unmarshal(raw, &row); err != nil {
				return err
			}
			for k := range row {
				keys[k] = true
			}
		}
		cols := sortedLabels(keys)
		if len(cols) > 1024 || len(cols)*len(v.rows) > 8000000 {
			return fmt.Errorf("too many CSV cells, select fewer columns or use JSONL")
		}
		writer := csv.NewWriter(w)
		header := []string{"index", "partial"}
		for _, k := range cols {
			header = append(header, "row."+k)
		}
		if err := writer.Write(header); err != nil {
			return err
		}
		for i, raw := range v.rows {
			var row map[string]json.RawMessage
			if err := json.Unmarshal(raw, &row); err != nil {
				return err
			}
			fields := []string{strconv.Itoa(i), strconv.FormatBool(v.partial)}
			for _, k := range cols {
				fields = append(fields, string(row[k]))
			}
			if err := writer.Write(fields); err != nil {
				return err
			}
		}
		writer.Flush()
		return writer.Error()
	})
	if err != nil {
		return "", err
	}
	return storeResponse(in, resultRow{"format": format[1:], "rows": len(v.rows), "partial": v.partial})
}

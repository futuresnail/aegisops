package accessarchive

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"ops-monitor/server/internal/model"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// AccessLogActions defines the AuditLog action types that belong to IP access / security block history.
var AccessLogActions = []string{
	"gate_444_block",
	"firewall_drop",
	"ssh_brute",
	"intrusion_block",
	"grant_ip",
	"grant_fixed_ip",
	"login",
}

// ArchivedRecord is the compact JSONL schema stored inside each daily .jsonl.gz archive file.
type ArchivedRecord struct {
	ID           uint   `json:"id"`
	Actor        string `json:"actor"`
	Action       string `json:"action"`
	Target       string `json:"target"`
	ClientIP     string `json:"client_ip"`
	Detail       string `json:"detail"`
	AccessMethod string `json:"access_method,omitempty"`
	RouteChainGz string `json:"route_chain_gz,omitempty"`
	CreatedAt    string `json:"created_at"` // RFC3339
}

type CompressResult struct {
	ArchivedDates   []string `json:"archived_dates"`
	ArchivedRecords int      `json:"archived_records"`
	RawBytes        int64    `json:"raw_bytes"`
	CompressedBytes int64    `json:"compressed_bytes"`
}

var archiveMu sync.Mutex

// IsDenyAction returns true if the audit action represents a blocked / rejected IP event.
func IsDenyAction(action string) bool {
	return action == "gate_444_block" || action == "firewall_drop" || action == "ssh_brute" || action == "intrusion_block"
}

// CompressBefore archives all IP access AuditLog rows strictly older than cutoff into daily YYYY-MM-DD.jsonl.gz files,
// records metadata in access_log_archives, and deletes the archived rows from the hot audit_logs table.
func CompressBefore(db *gorm.DB, archiveDir string, cutoff time.Time) (*CompressResult, error) {
	archiveMu.Lock()
	defer archiveMu.Unlock()

	if strings.TrimSpace(archiveDir) == "" {
		return nil, fmt.Errorf("archive directory is not configured")
	}
	if err := os.MkdirAll(archiveDir, 0o700); err != nil {
		return nil, fmt.Errorf("create archive dir failed: %w", err)
	}

	var rows []model.AuditLog
	if err := db.Where("created_at < ? AND action IN ?", cutoff, AccessLogActions).
		Order("created_at asc").
		Find(&rows).Error; err != nil {
		return nil, fmt.Errorf("query cold access logs failed: %w", err)
	}

	res := &CompressResult{ArchivedDates: []string{}}
	if len(rows) == 0 {
		return res, nil
	}

	// Group rows by local calendar date YYYY-MM-DD
	byDate := make(map[string][]model.AuditLog)
	for _, r := range rows {
		d := r.CreatedAt.Local().Format("2006-01-02")
		byDate[d] = append(byDate[d], r)
	}

	dates := make([]string, 0, len(byDate))
	for d := range byDate {
		dates = append(dates, d)
	}
	sort.Strings(dates)

	for _, dateStr := range dates {
		dayRows := byDate[dateStr]
		fileName := dateStr + ".jsonl.gz"
		fullPath := filepath.Join(archiveDir, fileName)

		// Merge with any existing archive for the same date so archiving is idempotent
		mergedMap := make(map[uint]ArchivedRecord, len(dayRows))
		if existing, err := readArchiveFile(fullPath); err == nil {
			for _, rec := range existing {
				mergedMap[rec.ID] = rec
			}
		}
		idsToDelete := make([]uint, 0, len(dayRows))
		for _, r := range dayRows {
			idsToDelete = append(idsToDelete, r.ID)
			mergedMap[r.ID] = ArchivedRecord{
				ID:           r.ID,
				Actor:        r.Actor,
				Action:       r.Action,
				Target:       r.Target,
				ClientIP:     r.ClientIP,
				Detail:       r.Detail,
				AccessMethod: r.AccessMethod,
				RouteChainGz: r.RouteChainGz,
				CreatedAt:    r.CreatedAt.Format(time.RFC3339),
			}
		}

		merged := make([]ArchivedRecord, 0, len(mergedMap))
		for _, rec := range mergedMap {
			merged = append(merged, rec)
		}
		sort.Slice(merged, func(i, j int) bool {
			if merged[i].CreatedAt != merged[j].CreatedAt {
				return merged[i].CreatedAt > merged[j].CreatedAt
			}
			return merged[i].ID > merged[j].ID
		})

		rawBytes, compBytes, err := writeArchiveAtomic(fullPath, merged)
		if err != nil {
			return res, fmt.Errorf("write archive %s failed: %w", fileName, err)
		}

		meta := model.AccessLogArchive{
			ArchiveDate:     dateStr,
			FileName:        fileName,
			RecordCount:     len(merged),
			RawBytes:        rawBytes,
			CompressedBytes: compBytes,
		}
		if err := db.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "archive_date"}},
			DoUpdates: clause.AssignmentColumns([]string{"file_name", "record_count", "raw_bytes", "compressed_bytes", "updated_at"}),
		}).Create(&meta).Error; err != nil {
			return res, fmt.Errorf("save archive index %s failed: %w", dateStr, err)
		}

		// Delete archived rows in chunks of 500 to stay within SQLite bind parameter limits
		for i := 0; i < len(idsToDelete); i += 500 {
			end := i + 500
			if end > len(idsToDelete) {
				end = len(idsToDelete)
			}
			if err := db.Where("id IN ?", idsToDelete[i:end]).Delete(&model.AuditLog{}).Error; err != nil {
				log.Printf("[ACCESS_ARCHIVE] warn: prune archived rows for %s failed: %v", dateStr, err)
			}
		}

		res.ArchivedDates = append(res.ArchivedDates, dateStr)
		res.ArchivedRecords += len(dayRows)
		res.RawBytes += rawBytes
		res.CompressedBytes += compBytes
	}

	return res, nil
}

func writeArchiveAtomic(fullPath string, records []ArchivedRecord) (rawBytes int64, compBytes int64, err error) {
	var rawBuf bytes.Buffer
	enc := json.NewEncoder(&rawBuf)
	enc.SetEscapeHTML(false)
	for _, rec := range records {
		if err := enc.Encode(rec); err != nil {
			return 0, 0, err
		}
	}
	rawBytes = int64(rawBuf.Len())

	tmpPath := fullPath + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return 0, 0, err
	}
	gw, err := gzip.NewWriterLevel(f, gzip.BestCompression)
	if err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return 0, 0, err
	}
	if _, err := gw.Write(rawBuf.Bytes()); err != nil {
		_ = gw.Close()
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return 0, 0, err
	}
	if err := gw.Close(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return 0, 0, err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return 0, 0, err
	}

	fi, err := os.Stat(tmpPath)
	if err != nil {
		_ = os.Remove(tmpPath)
		return 0, 0, err
	}
	compBytes = fi.Size()

	if err := os.Rename(tmpPath, fullPath); err != nil {
		_ = os.Remove(tmpPath)
		return 0, 0, err
	}
	return rawBytes, compBytes, nil
}

// ReadArchiveDate transparently decompresses and returns all records from YYYY-MM-DD.jsonl.gz.
func ReadArchiveDate(archiveDir, dateStr string) ([]ArchivedRecord, error) {
	if !isSafeDateStr(dateStr) {
		return nil, fmt.Errorf("invalid archive date: %s", dateStr)
	}
	fullPath := filepath.Join(archiveDir, dateStr+".jsonl.gz")
	return readArchiveFile(fullPath)
}

func readArchiveFile(fullPath string) ([]ArchivedRecord, error) {
	f, err := os.Open(fullPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	gr, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	defer gr.Close()

	var out []ArchivedRecord
	scanner := bufio.NewScanner(gr)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var rec ArchivedRecord
		if err := json.Unmarshal([]byte(line), &rec); err == nil {
			out = append(out, rec)
		}
	}
	if err := scanner.Err(); err != nil {
		return out, err
	}
	return out, nil
}

func isSafeDateStr(s string) bool {
	if len(s) != 10 {
		return false
	}
	_, err := time.Parse("2006-01-02", s)
	return err == nil
}

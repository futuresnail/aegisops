package backup

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

type JobCommand struct {
	CommandID     string `json:"command_id"`
	RunToken      string `json:"run_token"`
	JobID         uint   `json:"job_id"`
	Name          string `json:"name"`
	BackupType       string `json:"backup_type"` // mysql, directory
	Target           string `json:"target"`
	Compression      string `json:"compression,omitempty"`       // tar.gz | zip | tar.xz | none
	CompressionLevel int    `json:"compression_level,omitempty"` // 1 | 6 | 9
	ExcludePatterns  string `json:"exclude_patterns,omitempty"`  // comma-separated globs
	LocalKeepDays    int    `json:"local_keep_days"`
	Bucket        string `json:"bucket"`
	Endpoint      string `json:"endpoint"` // e.g. https://mybucket-1250000000.cos.ap-guangzhou.myqcloud.com
	Region        string `json:"region"`
	Prefix        string `json:"prefix"`
	AccessKey     string `json:"access_key"`
	SecretKey     string `json:"secret_key"`
}

type ReportPayload struct {
	JobID           uint   `json:"job_id"`
	RunToken        string `json:"run_token"`
	Success         bool   `json:"success"`
	ObjectKey       string `json:"object_key"`
	SizeBytes       int64  `json:"size_bytes"`
	SHA256          string `json:"sha256"`
	DurationSeconds int    `json:"duration_seconds"`
	ErrorMessage    string `json:"error_message"`
}

type Runner struct {
	workDir      string
	serverURL    string
	nodeToken    string
	httpClient   *http.Client // external object storage (COS/S3) client — uses system roots, isolated from center pin
	centerClient *http.Client // center server client — shares --ca-cert / --cert-pin-sha256
}

func New(workDir, serverURL, nodeToken string) *Runner {
	return &Runner{
		workDir:      workDir,
		serverURL:    serverURL,
		nodeToken:    nodeToken,
		httpClient:   &http.Client{Timeout: 10 * time.Minute},
		centerClient: &http.Client{Timeout: 30 * time.Second},
	}
}

func (r *Runner) SetCenterClient(c *http.Client) {
	if c != nil {
		r.centerClient = c
	}
}

func (r *Runner) Execute(cmd JobCommand) error {
	start := time.Now()
	runTok := strings.TrimSpace(cmd.RunToken)
	if runTok == "" {
		runTok = strings.TrimSpace(cmd.CommandID)
	}
	report := ReportPayload{JobID: cmd.JobID, RunToken: runTok}

	jobDir := filepath.Join(r.workDir, fmt.Sprintf("job_%d", cmd.JobID))
	if err := os.MkdirAll(jobDir, 0o700); err != nil {
		report.ErrorMessage = fmt.Sprintf("mkdir workdir: %v", err)
		r.sendReport(report, start)
		return fmt.Errorf("%s", report.ErrorMessage)
	}

	ts := start.Format("20060102_150405")
	safeName := strings.ReplaceAll(strings.TrimSpace(cmd.Name), " ", "_")
	comp := strings.ToLower(strings.TrimSpace(cmd.Compression))
	if comp == "" {
		comp = "tar.gz"
	}
	level := cmd.CompressionLevel
	if level < 1 || level > 9 {
		level = 6
	}
	ext := ".tar.gz"
	switch comp {
	case "zip":
		ext = ".zip"
	case "tar.xz":
		ext = ".tar.xz"
	case "none":
		ext = ".tar"
	}
	archiveName := fmt.Sprintf("%s_%s%s", safeName, ts, ext)
	localPath := filepath.Join(jobDir, archiveName)

	var err error
	switch cmd.BackupType {
	case "mysql":
		err = r.dumpMySQL(cmd.Target, localPath, comp, level)
	default:
		var actualPath string
		actualPath, err = r.packTargets(cmd.Target, localPath, comp, level, cmd.ExcludePatterns)
		if err == nil && actualPath != "" {
			localPath = actualPath
			archiveName = filepath.Base(actualPath)
		}
	}
	if err != nil {
		report.ErrorMessage = fmt.Sprintf("package failed: %v", err)
		r.sendReport(report, start)
		return fmt.Errorf("%s", report.ErrorMessage)
	}

	info, err := os.Stat(localPath)
	if err != nil {
		report.ErrorMessage = fmt.Sprintf("stat archive: %v", err)
		r.sendReport(report, start)
		return fmt.Errorf("%s", report.ErrorMessage)
	}
	hashHex, err := fileSHA256(localPath)
	if err != nil {
		report.ErrorMessage = fmt.Sprintf("sha256: %v", err)
		r.sendReport(report, start)
		return fmt.Errorf("%s", report.ErrorMessage)
	}

	prefix := strings.Trim(cmd.Prefix, "/")
	objectKey := archiveName
	if prefix != "" {
		objectKey = prefix + "/" + archiveName
	}

	// Write-only PUT to S3/Tencent COS is mandatory; missing credentials must FAIL (never report false success)
	if strings.TrimSpace(cmd.Endpoint) == "" || strings.TrimSpace(cmd.AccessKey) == "" || strings.TrimSpace(cmd.SecretKey) == "" {
		report.ErrorMessage = "missing object storage endpoint or write-only credentials; upload aborted and local copy retained"
		r.sendReport(report, start)
		return fmt.Errorf("%s", report.ErrorMessage)
	}
	if err := r.uploadS3SigV4(cmd, objectKey, localPath, hashHex); err != nil {
		report.ErrorMessage = fmt.Sprintf("object storage upload failed: %v", err)
		r.sendReport(report, start)
		return fmt.Errorf("%s", report.ErrorMessage)
	}

	r.cleanupLocal(jobDir, cmd.LocalKeepDays)

	report.Success = true
	report.ObjectKey = objectKey
	report.SizeBytes = info.Size()
	report.SHA256 = hashHex
	if err := r.sendReport(report, start); err != nil {
		return fmt.Errorf("backup uploaded but center report failed: %w", err)
	}
	return nil
}

func (r *Runner) dumpMySQL(dbName, outPath, comp string, level int) error {
	sqlPath := strings.TrimSuffix(outPath, filepath.Ext(outPath)) + ".sql"
	dumpCmd := exec.Command("mysqldump", "--single-transaction", "--quick", dbName)
	f, err := os.Create(sqlPath)
	if err != nil {
		return err
	}
	dumpCmd.Stdout = f
	var stderr bytes.Buffer
	dumpCmd.Stderr = &stderr
	if err := dumpCmd.Run(); err != nil {
		_ = f.Close()
		_ = os.Remove(sqlPath)
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(stderr.String()))
	}
	_ = f.Close()
	defer os.Remove(sqlPath)
	if comp == "none" {
		return os.Rename(sqlPath, outPath)
	}
	_, err = r.packTargets(sqlPath, outPath, comp, level, "")
	return err
}

func splitTargetPaths(raw string) []string {
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	raw = strings.ReplaceAll(raw, "\n", ",")
	var out []string
	for _, p := range strings.Split(raw, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func splitExcludes(raw string) []string {
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	var out []string
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		for _, p := range strings.Split(line, ",") {
			p = strings.TrimSpace(p)
			if p == "" || strings.HasPrefix(p, "#") {
				continue
			}
			out = append(out, p)
		}
	}
	return out
}

// packTargets supports single file, multiple files, or directories with configurable compression (tar.gz, zip, tar.xz, none) and excludes.
func (r *Runner) packTargets(targetSpec, outPath, comp string, level int, excludeSpec string) (string, error) {
	paths := splitTargetPaths(targetSpec)
	if len(paths) == 0 {
		return "", fmt.Errorf("backup target path is empty")
	}
	excludes := splitExcludes(excludeSpec)

	// Single regular file with compression="none": copy directly without double-wrapping in tar!
	if comp == "none" && len(paths) == 1 {
		if st, err := os.Stat(paths[0]); err == nil && !st.IsDir() {
			directPath := strings.TrimSuffix(outPath, ".tar") + filepath.Ext(paths[0])
			src, err := os.Open(paths[0])
			if err != nil {
				return "", err
			}
			defer src.Close()
			dst, err := os.Create(directPath)
			if err != nil {
				return "", err
			}
			if _, err := io.Copy(dst, src); err != nil {
				_ = dst.Close()
				return "", err
			}
			if err := dst.Close(); err != nil {
				return "", err
			}
			return directPath, nil
		}
	}

	if comp == "zip" {
		if _, err := exec.LookPath("zip"); err == nil {
			args := []string{"-r", fmt.Sprintf("-%d", level), outPath}
			args = append(args, paths...)
			for _, ex := range excludes {
				clean := strings.TrimPrefix(ex, "/")
				if strings.HasSuffix(clean, "/") {
					dir := strings.TrimSuffix(clean, "/")
					args = append(args, "-x", "*/"+dir+"/*", "-x", dir+"/*")
				} else if !strings.Contains(clean, "/") {
					args = append(args, "-x", clean, "-x", "*/"+clean)
				} else {
					args = append(args, "-x", clean, "-x", "*/"+clean)
				}
			}
			out, err := exec.Command("zip", args...).CombinedOutput()
			if err != nil {
				return "", fmt.Errorf("zip %v: %s", err, strings.TrimSpace(string(out)))
			}
			return outPath, nil
		}
		// Fallback to tar.gz if zip binary is missing on host
		outPath = strings.TrimSuffix(outPath, ".zip") + ".tar.gz"
		comp = "tar.gz"
	}

	args := []string{}
	for _, ex := range excludes {
		clean := strings.TrimSuffix(strings.TrimPrefix(ex, "/"), "/")
		if clean != "" {
			args = append(args, "--exclude="+clean)
		}
	}
	env := os.Environ()
	switch comp {
	case "none":
		args = append(args, "-cf", outPath)
	case "tar.xz":
		args = append(args, "-cJf", outPath)
		env = append(env, fmt.Sprintf("XZ_OPT=-%d", level))
	default:
		args = append(args, "-czf", outPath)
		env = append(env, fmt.Sprintf("GZIP=-%d", level))
	}
	args = append(args, paths...)
	cmd := exec.Command("tar", args...)
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return outPath, nil
}

// uploadS3SigV4 performs an AWS SigV4 / Tencent COS compatible write-only PutObject.
func (r *Runner) uploadS3SigV4(cmd JobCommand, objectKey, filePath, payloadHash string) error {
	f, err := os.Open(filePath)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}

	endpoint := strings.TrimRight(cmd.Endpoint, "/")
	u, err := url.Parse(endpoint + "/" + strings.TrimLeft(objectKey, "/"))
	if err != nil {
		return err
	}

	now := time.Now().UTC()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")
	region := cmd.Region
	if region == "" {
		region = "ap-guangzhou"
	}

	req, err := http.NewRequest(http.MethodPut, u.String(), f)
	if err != nil {
		return err
	}
	req.ContentLength = info.Size()
	req.Header.Set("Host", u.Host)
	req.Header.Set("x-amz-content-sha256", payloadHash)
	req.Header.Set("x-amz-date", amzDate)

	canonicalHeaders := fmt.Sprintf("host:%s\nx-amz-content-sha256:%s\nx-amz-date:%s\n", u.Host, payloadHash, amzDate)
	signedHeaders := "host;x-amz-content-sha256;x-amz-date"
	canonicalRequest := fmt.Sprintf("PUT\n%s\n\n%s\n%s\n%s", u.EscapedPath(), canonicalHeaders, signedHeaders, payloadHash)

	scope := fmt.Sprintf("%s/%s/s3/aws4_request", dateStamp, region)
	stringToSign := fmt.Sprintf("AWS4-HMAC-SHA256\n%s\n%s\n%s", amzDate, scope, sha256HexString(canonicalRequest))

	kDate := hmacSHA256([]byte("AWS4"+cmd.SecretKey), dateStamp)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, "s3")
	kSigning := hmacSHA256(kService, "aws4_request")
	signature := hex.EncodeToString(hmacSHA256(kSigning, stringToSign))

	authHeader := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		cmd.AccessKey, scope, signedHeaders, signature)
	req.Header.Set("Authorization", authHeader)

	cli := r.centerClient
	if cli == nil {
		cli = r.httpClient
	}
	resp, err := cli.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("PUT status %d: %s", resp.StatusCode, string(b))
	}
	return nil
}

func (r *Runner) cleanupLocal(jobDir string, keepDays int) {
	if keepDays <= 0 {
		keepDays = 2
	}
	cutoff := time.Now().AddDate(0, 0, -keepDays)
	entries, err := os.ReadDir(jobDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if info, err := e.Info(); err == nil && info.ModTime().Before(cutoff) {
			_ = os.Remove(filepath.Join(jobDir, e.Name()))
		}
	}
}

func (r *Runner) sendReport(report ReportPayload, start time.Time) error {
	report.DurationSeconds = int(time.Since(start).Seconds())
	body, _ := json.Marshal(report)
	cli := r.centerClient
	if cli == nil {
		cli = r.httpClient
	}
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			time.Sleep(time.Duration(attempt) * 200 * time.Millisecond)
		}
		req, err := http.NewRequest(http.MethodPost, r.serverURL+"/api/agent/backup-report", bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Node-Token", r.nodeToken)
		resp, err := cli.Do(req)
		if err != nil {
			lastErr = err
			log.Printf("[BACKUP] report attempt %d failed: %v", attempt+1, err)
			continue
		}
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		_ = resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return nil
		}
		lastErr = fmt.Errorf("center backup-report HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
		log.Printf("[BACKUP] report attempt %d rejected: %v", attempt+1, lastErr)
	}
	return lastErr
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func sha256HexString(s string) string {
	b := sha256.Sum256([]byte(s))
	return hex.EncodeToString(b[:])
}

func hmacSHA256(key []byte, msg string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(msg))
	return mac.Sum(nil)
}

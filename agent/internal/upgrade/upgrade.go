package upgrade

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type Command struct {
	CommandID      string `json:"command_id"`
	TargetVersion  string `json:"target_version"`
	Arch           string `json:"arch"`
	DownloadPath   string `json:"download_path"`
	ExpectedSHA256 string `json:"expected_sha256"`
}

type PendingMarker struct {
	CommandID     string `json:"command_id"`
	TargetVersion string `json:"target_version"`
	BackupPath    string `json:"backup_path"`
	StartedAt     int64  `json:"started_at"`
}

type Upgrader struct {
	serverURL    string
	nodeToken    string
	centerClient *http.Client
	exePath      string
	stateFile    string
	exitFn       func(code int)
}

func New(serverURL, nodeToken string, centerClient *http.Client, exePath, stateDir string) *Upgrader {
	if centerClient == nil {
		centerClient = &http.Client{Timeout: 2 * time.Minute}
	}
	if strings.TrimSpace(exePath) == "" {
		exePath, _ = os.Executable()
	}
	if strings.TrimSpace(stateDir) == "" {
		stateDir = filepath.Dir(exePath)
	}
	return &Upgrader{
		serverURL:    strings.TrimRight(serverURL, "/"),
		nodeToken:    nodeToken,
		centerClient: centerClient,
		exePath:      exePath,
		stateFile:    filepath.Join(stateDir, ".pending_upgrade.json"),
		exitFn:       os.Exit,
	}
}

func (u *Upgrader) SetExitFuncForTest(fn func(int)) {
	u.exitFn = fn
}

// Execute safely downloads the target Agent binary ONLY from the trusted center server,
// validates Linux ELF magic + SHA-256, backs up the current executable, writes the pending
// rollback marker, atomically replaces the binary, and triggers restart.
func (u *Upgrader) Execute(cmd Command, onStage func(status, msg string)) error {
	report := func(st, msg string) {
		if onStage != nil {
			onStage(st, msg)
		}
	}

	dlPath := strings.TrimSpace(cmd.DownloadPath)
	if !strings.HasPrefix(dlPath, "/downloads/") || strings.Contains(dlPath, "..") || strings.Contains(dlPath, "://") {
		return fmt.Errorf("拒绝非法下载路径 %q（仅允许从已建立信任的中心端 /downloads/ 拉取）", dlPath)
	}
	expected := strings.ToLower(strings.TrimSpace(cmd.ExpectedSHA256))
	if len(expected) != 64 {
		return fmt.Errorf("缺少合法的 64 位 SHA-256 校验值，已拒绝升级")
	}

	report("downloading", fmt.Sprintf("正在从可信中心端下载 %s (%s)", dlPath, cmd.TargetVersion))
	req, err := http.NewRequest(http.MethodGet, u.serverURL+dlPath, nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-Node-Token", u.nodeToken)
	resp, err := u.centerClient.Do(req)
	if err != nil {
		return fmt.Errorf("下载新版本失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("中心端返回 HTTP %d，中止升级", resp.StatusCode)
	}

	dir := filepath.Dir(u.exePath)
	tmpNew, err := os.CreateTemp(dir, ".ops-agent-new-*")
	if err != nil {
		return fmt.Errorf("创建临时升级文件失败: %w", err)
	}
	tmpPath := tmpNew.Name()
	cleanupTmp := func() { _ = os.Remove(tmpPath) }

	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmpNew, h), io.LimitReader(resp.Body, 100*1024*1024))
	_ = tmpNew.Close()
	if err != nil || n < 4 {
		cleanupTmp()
		return fmt.Errorf("写入新版本失败: %v", err)
	}

	report("verifying", "正在校验 Linux ELF 文件头与 SHA-256 摘要")
	head := make([]byte, 4)
	if f, err := os.Open(tmpPath); err == nil {
		_, _ = io.ReadFull(f, head)
		_ = f.Close()
	}
	if !bytes.Equal(head, []byte{0x7f, 'E', 'L', 'F'}) {
		cleanupTmp()
		return fmt.Errorf("下载文件不是合法的 Linux ELF 可执行程序（防止误下 HTML 页面），已中止升级")
	}
	actual := hex.EncodeToString(h.Sum(nil))
	if actual != expected {
		cleanupTmp()
		return fmt.Errorf("SHA-256 校验失败（预期 %s，实际 %s），已中止升级", expected, actual)
	}
	if err := os.Chmod(tmpPath, 0o755); err != nil {
		cleanupTmp()
		return fmt.Errorf("设置可执行权限失败: %w", err)
	}

	// Backup current binary before atomic replacement
	backupPath := u.exePath + ".bak"
	if err := copyFile(u.exePath, backupPath, 0o755); err != nil {
		cleanupTmp()
		return fmt.Errorf("备份当前 Agent 二进制失败（未改动原程序）: %w", err)
	}

	// Persist pending upgrade marker BEFORE swap so startup watchdog can verify or rollback
	if err := os.MkdirAll(filepath.Dir(u.stateFile), 0o700); err != nil {
		cleanupTmp()
		return fmt.Errorf("创建升级状态目录失败: %w", err)
	}
	markerBytes, _ := json.Marshal(PendingMarker{
		CommandID:     cmd.CommandID,
		TargetVersion: cmd.TargetVersion,
		BackupPath:    backupPath,
		StartedAt:     time.Now().Unix(),
	})
	if err := os.WriteFile(u.stateFile, markerBytes, 0o600); err != nil {
		cleanupTmp()
		return fmt.Errorf("写入待核验升级标记失败: %w", err)
	}

	// Atomic replace executable
	if err := os.Rename(tmpPath, u.exePath); err != nil {
		cleanupTmp()
		_ = os.Remove(u.stateFile)
		return fmt.Errorf("原子替换 Agent 二进制失败（原程序未改动）: %w", err)
	}

	report("restarting", fmt.Sprintf("已校验并替换至 %s，正在重启由 systemd 拉起新版本", cmd.TargetVersion))
	if u.exitFn != nil {
		u.exitFn(0)
	}
	return nil
}

// VerifyOrRollbackOnStartup checks if a pending upgrade marker exists after restart.
// If healthCheckFn succeeds, removes the marker and reports "succeeded".
// If healthCheckFn fails, restores the backup binary automatically and reports "rolled_back".
func (u *Upgrader) VerifyOrRollbackOnStartup(healthCheckFn func() error) (cmdID, status, msg string, hasPending bool) {
	raw, err := os.ReadFile(u.stateFile)
	if err != nil {
		return "", "", "", false
	}
	var m PendingMarker
	if err := json.Unmarshal(raw, &m); err != nil || m.CommandID == "" {
		_ = os.Remove(u.stateFile)
		return "", "", "", false
	}

	if healthCheckFn == nil || healthCheckFn() == nil {
		_ = os.Remove(u.stateFile)
		return m.CommandID, "succeeded", fmt.Sprintf("新版本 %s 启动并通过中心端健康核验", m.TargetVersion), true
	}

	// Health check failed -> automatic rollback to backup executable!
	if m.BackupPath != "" {
		if rerr := copyFile(m.BackupPath, u.exePath, 0o755); rerr != nil {
			_ = os.Remove(u.stateFile)
			return m.CommandID, "failed", fmt.Sprintf("新版本健康核验失败且自动回滚异常: %v", rerr), true
		}
	}
	_ = os.Remove(u.stateFile)
	return m.CommandID, "rolled_back", fmt.Sprintf("新版本 %s 启动后健康核验失败，已自动回滚至上一版本", m.TargetVersion), true
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

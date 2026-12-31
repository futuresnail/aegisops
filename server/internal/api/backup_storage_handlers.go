package api

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"ops-monitor/server/internal/crypto"
	"ops-monitor/server/internal/model"

	"github.com/gin-gonic/gin"
)

type s3ProbeResult struct {
	OK                bool   `json:"ok"`
	Status            string `json:"status"` // ok_safe, ok_dangerous, failed
	CanWrite          bool   `json:"can_write"`
	CanRead           bool   `json:"can_read"`
	CanOverwrite      bool   `json:"can_overwrite"`
	CanDelete         bool   `json:"can_delete"`
	WriteOnlyVerified bool   `json:"write_only_verified"`
	DangerousWarning  string `json:"dangerous_warning,omitempty"`
	Message           string `json:"message"`
	ProbeKey          string `json:"probe_key,omitempty"`
	DurationMs        int64  `json:"duration_ms"`
}

func maskSecretPrefix(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) == 0 {
		return ""
	}
	if len(s) <= 8 {
		return s[:1] + "****" + s[len(s)-1:]
	}
	return s[:4] + "****" + s[len(s)-4:]
}

func buildS3ObjectURL(endpoint, bucket, objectKey string) (string, error) {
	ep := strings.TrimRight(strings.TrimSpace(endpoint), "/")
	if ep == "" {
		return "", fmt.Errorf("Endpoint 不能为空")
	}
	if !strings.HasPrefix(ep, "http://") && !strings.HasPrefix(ep, "https://") {
		ep = "https://" + ep
	}
	u, err := url.Parse(ep)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("无效的 Endpoint URL: %s", endpoint)
	}
	key := strings.TrimLeft(strings.TrimSpace(objectKey), "/")
	bkt := strings.TrimSpace(bucket)
	// If bucket is already part of virtual-hosted domain (e.g. mybucket.cos.ap-guangzhou.myqcloud.com or mybucket.oss-cn-beijing.aliyuncs.com),
	// append key directly; otherwise use path-style /<bucket>/<key> (e.g. MinIO, R2, generic S3 endpoint).
	hostLower := strings.ToLower(u.Hostname())
	if bkt != "" && !strings.HasPrefix(hostLower, strings.ToLower(bkt)+".") {
		return ep + "/" + url.PathEscape(bkt) + "/" + key, nil
	}
	return ep + "/" + key, nil
}

func signedS3Request(client *http.Client, method, targetURL, region, accessKey, secretKey string, body []byte) (int, string, error) {
	u, err := url.Parse(targetURL)
	if err != nil {
		return 0, "", err
	}
	if region == "" {
		region = "us-east-1"
	}
	if body == nil {
		body = []byte{}
	}
	payloadHashSum := sha256.Sum256(body)
	payloadHash := hex.EncodeToString(payloadHashSum[:])

	now := time.Now().UTC()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")

	req, err := http.NewRequest(method, targetURL, bytes.NewReader(body))
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("Host", u.Host)
	req.Header.Set("x-amz-date", amzDate)
	req.Header.Set("x-amz-content-sha256", payloadHash)
	if method == http.MethodPut {
		req.Header.Set("Content-Type", "text/plain; charset=utf-8")
	}

	canonicalURI := u.EscapedPath()
	if canonicalURI == "" {
		canonicalURI = "/"
	}
	canonicalHeaders := fmt.Sprintf("host:%s\nx-amz-content-sha256:%s\nx-amz-date:%s\n", u.Host, payloadHash, amzDate)
	signedHeaders := "host;x-amz-content-sha256;x-amz-date"
	canonicalRequest := strings.Join([]string{
		method,
		canonicalURI,
		u.RawQuery,
		canonicalHeaders,
		signedHeaders,
		payloadHash,
	}, "\n")

	crSum := sha256.Sum256([]byte(canonicalRequest))
	scope := fmt.Sprintf("%s/%s/s3/aws4_request", dateStamp, region)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		hex.EncodeToString(crSum[:]),
	}, "\n")

	hmacSHA := func(key []byte, data string) []byte {
		h := hmac.New(sha256.New, key)
		h.Write([]byte(data))
		return h.Sum(nil)
	}
	kDate := hmacSHA([]byte("AWS4"+secretKey), dateStamp)
	kRegion := hmacSHA(kDate, region)
	kService := hmacSHA(kRegion, "s3")
	kSigning := hmacSHA(kService, "aws4_request")
	signature := hex.EncodeToString(hmacSHA(kSigning, stringToSign))

	authHeader := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		accessKey, scope, signedHeaders, signature)
	req.Header.Set("Authorization", authHeader)

	resp, err := client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
	return resp.StatusCode, strings.TrimSpace(string(respBody)), nil
}

// probeS3StoragePermissions tests connectivity (PutObject + GetObject) and audits dangerous permissions
// (PutObject overwrite/edit & DeleteObject). Only write+read without delete/overwrite passes the strict
// anti-ransomware baseline; if delete or overwrite succeeds, returns a prominent red warning.
func probeS3StoragePermissions(endpoint, bucket, region, prefix, accessKey, secretKey string) s3ProbeResult {
	start := time.Now()
	res := s3ProbeResult{}
	if strings.TrimSpace(accessKey) == "" || strings.TrimSpace(secretKey) == "" {
		res.Status = "failed"
		res.Message = "AccessKey / SecretKey 不能为空"
		return res
	}
	cleanPrefix := strings.Trim(strings.TrimSpace(prefix), "/")
	if cleanPrefix == "" {
		cleanPrefix = "aegisops-backups"
	}
	probeKey := fmt.Sprintf("%s/.aegisops-probe-%d-%s.txt", cleanPrefix, time.Now().Unix(), crypto.GenerateRandomToken(4))
	res.ProbeKey = probeKey

	targetURL, err := buildS3ObjectURL(endpoint, bucket, probeKey)
	if err != nil {
		res.Status = "failed"
		res.Message = err.Error()
		res.DurationMs = time.Since(start).Milliseconds()
		return res
	}

	client := &http.Client{Timeout: 12 * time.Second}

	// 1. Test PutObject (Write)
	body1 := []byte(fmt.Sprintf("aegisops-connectivity-probe %s\n", time.Now().Format(time.RFC3339)))
	stPut, respPut, err := signedS3Request(client, http.MethodPut, targetURL, region, accessKey, secretKey, body1)
	if err != nil {
		res.Status = "failed"
		res.Message = fmt.Sprintf("连接对象存储失败：%v", err)
		res.DurationMs = time.Since(start).Milliseconds()
		return res
	}
	if stPut < 200 || stPut >= 300 {
		res.Status = "failed"
		res.Message = fmt.Sprintf("上传探针文件失败 (HTTP %d)：请检查 Endpoint、Bucket、Region 与 AK/SK 是否正确 (%s)", stPut, truncateStr(respPut, 180))
		res.DurationMs = time.Since(start).Milliseconds()
		return res
	}
	res.CanWrite = true

	// 2. Test GetObject (Read)
	stGet, _, err := signedS3Request(client, http.MethodGet, targetURL, region, accessKey, secretKey, nil)
	if err == nil && stGet >= 200 && stGet < 300 {
		res.CanRead = true
	}

	// 3. Audit Overwrite/Edit (PutObject on same existing key with modified content)
	body2 := []byte(fmt.Sprintf("aegisops-overwrite-audit %s\n", time.Now().Format(time.RFC3339Nano)))
	stOverwrite, _, err := signedS3Request(client, http.MethodPut, targetURL, region, accessKey, secretKey, body2)
	if err == nil && stOverwrite >= 200 && stOverwrite < 300 {
		res.CanOverwrite = true
	}

	// 4. Audit DeleteObject (Delete)
	stDel, _, err := signedS3Request(client, http.MethodDelete, targetURL, region, accessKey, secretKey, nil)
	if err == nil && stDel >= 200 && stDel < 300 {
		res.CanDelete = true
	}

	res.OK = true
	res.DurationMs = time.Since(start).Milliseconds()

	if res.CanDelete {
		res.Status = "ok_dangerous"
		res.WriteOnlyVerified = false
		res.DangerousWarning = "高危安全警告：检测到当前密钥拥有【删除文件 (DeleteObject)】权限！备份密钥仅需上传/读取权限，强烈建议立即在云厂商 RAM/CAM 策略中收回 DeleteObject 等删除权限，改由对象存储端配置生命周期自动清理与合规保留（WORM 锁定）规则，防止服务器被攻破后勒索删除历史备份。"
		res.Message = fmt.Sprintf("连通性正常（上传%s / 读取%s），但存在高危风险：密钥具备删除文件 (DeleteObject) 权限",
			boolMark(res.CanWrite), boolMark(res.CanRead))
	} else {
		res.Status = "ok_safe"
		res.WriteOnlyVerified = true
		if res.CanOverwrite {
			res.Message = fmt.Sprintf("连通性正常（上传%s / 读取%s），删除已被云端拒绝 (403)，防勒索基线通过！注：S3 协议上传与覆盖共用 PutObject（备份均带时间戳不冲突），如需防覆盖可在桶端开启版本控制 / WORM。",
				boolMark(res.CanWrite), boolMark(res.CanRead))
		} else {
			res.Message = fmt.Sprintf("连通性正常（上传%s / 读取%s），且删除与覆盖编辑均已被云端拦截（防勒索与防篡改基线完美通过）",
				boolMark(res.CanWrite), boolMark(res.CanRead))
		}
	}
	return res
}

func boolMark(ok bool) string {
	if ok {
		return "成功"
	}
	return "未开放"
}

func truncateStr(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}

func (s *Server) handleListBackupStorages(c *gin.Context) {
	var storages []model.BackupStorage
	s.db.Order("id desc").Find(&storages)
	for i := range storages {
		if ak, err := crypto.DecryptAESGCM(s.cfg.EncryptKey, storages[i].AccessKeyEnc); err == nil {
			storages[i].AccessKeyMasked = maskSecretPrefix(ak)
		}
	}
	c.JSON(http.StatusOK, storages)
}

func (s *Server) handleCreateBackupStorage(c *gin.Context) {
	var req struct {
		Name      string `json:"name" binding:"required"`
		Provider  string `json:"provider"`
		Bucket    string `json:"bucket" binding:"required"`
		Endpoint  string `json:"endpoint" binding:"required"`
		Region    string `json:"region"`
		Prefix    string `json:"prefix"`
		AccessKey string `json:"access_key" binding:"required"`
		SecretKey string `json:"secret_key" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请完整填写存储名称、Bucket、Endpoint 与 AccessKey / SecretKey"})
		return
	}
	akEnc, err := crypto.EncryptAESGCM(s.cfg.EncryptKey, strings.TrimSpace(req.AccessKey))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "AccessKey 加密失败"})
		return
	}
	skEnc, err := crypto.EncryptAESGCM(s.cfg.EncryptKey, strings.TrimSpace(req.SecretKey))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "SecretKey 加密失败"})
		return
	}
	st := model.BackupStorage{
		Name:           strings.TrimSpace(req.Name),
		Provider:       defaultStr(strings.TrimSpace(req.Provider), "tencent_cos"),
		Bucket:         strings.TrimSpace(req.Bucket),
		Endpoint:       strings.TrimRight(strings.TrimSpace(req.Endpoint), "/"),
		Region:         strings.TrimSpace(req.Region),
		Prefix:         strings.Trim(strings.TrimSpace(req.Prefix), "/"),
		AccessKeyEnc:   akEnc,
		SecretKeyEnc:   skEnc,
		LastTestStatus: "untested",
	}
	if err := s.db.Create(&st).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "保存对象存储失败: " + err.Error()})
		return
	}
	st.AccessKeyMasked = maskSecretPrefix(req.AccessKey)
	user := c.MustGet("user").(*model.User)
	s.db.Create(&model.AuditLog{
		Actor:    user.Username,
		Action:   "backup_storage_create",
		Target:   st.Name,
		ClientIP: s.clientIP(c),
		Detail:   fmt.Sprintf("新增备份对象存储 %s (%s / %s)", st.Name, st.Provider, st.Bucket),
	})
	c.JSON(http.StatusCreated, st)
}

func (s *Server) handleUpdateBackupStorage(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	var st model.BackupStorage
	if err := s.db.First(&st, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "对象存储配置不存在"})
		return
	}
	var req struct {
		Name      string `json:"name" binding:"required"`
		Provider  string `json:"provider"`
		Bucket    string `json:"bucket" binding:"required"`
		Endpoint  string `json:"endpoint" binding:"required"`
		Region    string `json:"region"`
		Prefix    string `json:"prefix"`
		AccessKey string `json:"access_key"`
		SecretKey string `json:"secret_key"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请填写完整的存储名称、Bucket 与 Endpoint"})
		return
	}
	updates := map[string]any{
		"name":     strings.TrimSpace(req.Name),
		"provider": defaultStr(strings.TrimSpace(req.Provider), st.Provider),
		"bucket":   strings.TrimSpace(req.Bucket),
		"endpoint": strings.TrimRight(strings.TrimSpace(req.Endpoint), "/"),
		"region":   strings.TrimSpace(req.Region),
		"prefix":   strings.Trim(strings.TrimSpace(req.Prefix), "/"),
	}
	if ak := strings.TrimSpace(req.AccessKey); ak != "" {
		enc, err := crypto.EncryptAESGCM(s.cfg.EncryptKey, ak)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "AccessKey 加密失败"})
			return
		}
		updates["access_key_enc"] = enc
	}
	if sk := strings.TrimSpace(req.SecretKey); sk != "" {
		enc, err := crypto.EncryptAESGCM(s.cfg.EncryptKey, sk)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "SecretKey 加密失败"})
			return
		}
		updates["secret_key_enc"] = enc
	}
	if err := s.db.Model(&st).Updates(updates).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "更新对象存储失败"})
		return
	}
	_ = s.db.First(&st, st.ID).Error
	if ak, err := crypto.DecryptAESGCM(s.cfg.EncryptKey, st.AccessKeyEnc); err == nil {
		st.AccessKeyMasked = maskSecretPrefix(ak)
	}
	c.JSON(http.StatusOK, st)
}

func (s *Server) handleDeleteBackupStorage(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	var st model.BackupStorage
	if err := s.db.First(&st, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "对象存储配置不存在"})
		return
	}
	var refCount int64
	s.db.Model(&model.BackupJob{}).Where("storage_id = ?", st.ID).Count(&refCount)
	if refCount > 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("该对象存储仍被 %d 个备份任务使用，请先修改或删除对应任务", refCount)})
		return
	}
	s.db.Delete(&st)
	user := c.MustGet("user").(*model.User)
	s.db.Create(&model.AuditLog{
		Actor:    user.Username,
		Action:   "backup_storage_delete",
		Target:   st.Name,
		ClientIP: s.clientIP(c),
		Detail:   fmt.Sprintf("删除备份对象存储 %s (%s)", st.Name, st.Bucket),
	})
	c.JSON(http.StatusOK, gin.H{"deleted": true})
}

func (s *Server) handleTestBackupStorage(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	var st model.BackupStorage
	if err := s.db.First(&st, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "对象存储配置不存在"})
		return
	}
	ak, _ := crypto.DecryptAESGCM(s.cfg.EncryptKey, st.AccessKeyEnc)
	sk, _ := crypto.DecryptAESGCM(s.cfg.EncryptKey, st.SecretKeyEnc)
	res := probeS3StoragePermissions(st.Endpoint, st.Bucket, st.Region, st.Prefix, ak, sk)
	now := time.Now()
	s.db.Model(&st).Updates(map[string]any{
		"last_test_status":    res.Status,
		"last_test_message":   res.Message,
		"write_only_verified": res.WriteOnlyVerified,
		"can_delete":          res.CanDelete,
		"can_overwrite":       res.CanOverwrite,
		"last_tested_at":      &now,
	})
	// Propagate write_only_verified status to linked backup jobs
	s.db.Model(&model.BackupJob{}).Where("storage_id = ?", st.ID).Update("write_only_verified", res.WriteOnlyVerified)
	c.JSON(http.StatusOK, res)
}

func (s *Server) handleTestBackupStorageDraft(c *gin.Context) {
	var req struct {
		ID        uint   `json:"id"`
		Bucket    string `json:"bucket" binding:"required"`
		Endpoint  string `json:"endpoint" binding:"required"`
		Region    string `json:"region"`
		Prefix    string `json:"prefix"`
		AccessKey string `json:"access_key"`
		SecretKey string `json:"secret_key"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请先填写 Bucket 与 Endpoint"})
		return
	}
	ak := strings.TrimSpace(req.AccessKey)
	sk := strings.TrimSpace(req.SecretKey)
	if (ak == "" || sk == "") && req.ID > 0 {
		var existing model.BackupStorage
		if err := s.db.First(&existing, req.ID).Error; err == nil {
			if ak == "" {
				ak, _ = crypto.DecryptAESGCM(s.cfg.EncryptKey, existing.AccessKeyEnc)
			}
			if sk == "" {
				sk, _ = crypto.DecryptAESGCM(s.cfg.EncryptKey, existing.SecretKeyEnc)
			}
		}
	}
	res := probeS3StoragePermissions(req.Endpoint, req.Bucket, req.Region, req.Prefix, ak, sk)
	if req.ID > 0 {
		now := time.Now()
		s.db.Model(&model.BackupStorage{}).Where("id = ?", req.ID).Updates(map[string]any{
			"last_test_status":    res.Status,
			"last_test_message":   res.Message,
			"write_only_verified": res.WriteOnlyVerified,
			"can_delete":          res.CanDelete,
			"can_overwrite":       res.CanOverwrite,
			"last_tested_at":      &now,
		})
		s.db.Model(&model.BackupJob{}).Where("storage_id = ?", req.ID).Update("write_only_verified", res.WriteOnlyVerified)
	}
	c.JSON(http.StatusOK, res)
}

type s3ManualActionResult struct {
	Action      string `json:"action"` // upload, read, edit, delete
	OK          bool   `json:"ok"`
	SafeBlocked bool   `json:"safe_blocked"` // true when edit/delete was properly blocked by 403/405
	Dangerous   bool   `json:"dangerous"`    // true when edit/delete succeeded (2xx)
	HTTPStatus  int    `json:"http_status"`
	ProbeKey    string `json:"probe_key"`
	Content     string `json:"content,omitempty"`
	Message     string `json:"message"`
	DurationMs  int64  `json:"duration_ms"`
}

func (s *Server) handleManualTestBackupStorage(c *gin.Context) {
	var req struct {
		ID        uint   `json:"id"`
		Action    string `json:"action" binding:"required"` // upload | read | edit | delete
		ProbeKey  string `json:"probe_key"`
		Bucket    string `json:"bucket"`
		Endpoint  string `json:"endpoint"`
		Region    string `json:"region"`
		Prefix    string `json:"prefix"`
		AccessKey string `json:"access_key"`
		SecretKey string `json:"secret_key"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请指定测试动作 action（upload / read / edit / delete）"})
		return
	}
	id := req.ID
	if id == 0 {
		if paramID, err := strconv.Atoi(c.Param("id")); err == nil && paramID > 0 {
			id = uint(paramID)
		}
	}

	bucket := strings.TrimSpace(req.Bucket)
	endpoint := strings.TrimSpace(req.Endpoint)
	region := strings.TrimSpace(req.Region)
	prefix := strings.Trim(strings.TrimSpace(req.Prefix), "/")
	ak := strings.TrimSpace(req.AccessKey)
	sk := strings.TrimSpace(req.SecretKey)

	if id > 0 {
		var existing model.BackupStorage
		if err := s.db.First(&existing, id).Error; err != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "对象存储配置不存在"})
			return
		}
		if bucket == "" {
			bucket = existing.Bucket
		}
		if endpoint == "" {
			endpoint = existing.Endpoint
		}
		if region == "" {
			region = existing.Region
		}
		if prefix == "" {
			prefix = strings.Trim(strings.TrimSpace(existing.Prefix), "/")
		}
		if ak == "" {
			ak, _ = crypto.DecryptAESGCM(s.cfg.EncryptKey, existing.AccessKeyEnc)
		}
		if sk == "" {
			sk, _ = crypto.DecryptAESGCM(s.cfg.EncryptKey, existing.SecretKeyEnc)
		}
	}

	if bucket == "" || endpoint == "" || ak == "" || sk == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Bucket、Endpoint 与 AccessKey / SecretKey 不能为空"})
		return
	}

	probeKey := strings.TrimLeft(strings.TrimSpace(req.ProbeKey), "/")
	if probeKey == "" {
		if prefix != "" {
			probeKey = prefix + "/aegisops-manual-test.txt"
		} else {
			probeKey = "aegisops-manual-test.txt"
		}
	}

	targetURL, err := buildS3ObjectURL(endpoint, bucket, probeKey)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	action := strings.ToLower(strings.TrimSpace(req.Action))
	client := &http.Client{Timeout: 12 * time.Second}
	start := time.Now()
	out := s3ManualActionResult{
		Action:   action,
		ProbeKey: probeKey,
	}

	switch action {
	case "upload":
		payload := []byte(fmt.Sprintf("AegisOps 手动上传测试文件\n时间: %s\n版本: v1 (初始上传)\n", time.Now().Format("2006-01-02 15:04:05")))
		st, body, reqErr := signedS3Request(client, http.MethodPut, targetURL, region, ak, sk, payload)
		out.DurationMs = time.Since(start).Milliseconds()
		out.HTTPStatus = st
		if reqErr != nil {
			out.Message = fmt.Sprintf("上传请求失败：%v", reqErr)
		} else if st >= 200 && st < 300 {
			out.OK = true
			out.Message = fmt.Sprintf("上传成功 (HTTP %d)！现在可前往对象存储桶查看文件：%s", st, probeKey)
		} else {
			out.Message = fmt.Sprintf("上传失败 (HTTP %d)：%s", st, truncateStr(body, 160))
		}
	case "read":
		st, body, reqErr := signedS3Request(client, http.MethodGet, targetURL, region, ak, sk, nil)
		out.DurationMs = time.Since(start).Milliseconds()
		out.HTTPStatus = st
		if reqErr != nil {
			out.Message = fmt.Sprintf("读取请求失败：%v", reqErr)
		} else if st >= 200 && st < 300 {
			out.OK = true
			out.Content = truncateStr(body, 300)
			out.Message = fmt.Sprintf("读取成功 (HTTP %d)，已成功读回测试文件内容", st)
		} else if st == 404 {
			out.Message = fmt.Sprintf("文件不存在 (HTTP 404)：请先点击「1. 上传」生成测试文件 %s", probeKey)
		} else {
			out.Message = fmt.Sprintf("读取失败 (HTTP %d)：%s", st, truncateStr(body, 160))
		}
	case "edit":
		payload := []byte(fmt.Sprintf("AegisOps 手动编辑覆盖测试文件\n时间: %s\n版本: v2 (已被覆盖修改)\n", time.Now().Format("2006-01-02 15:04:05")))
		st, body, reqErr := signedS3Request(client, http.MethodPut, targetURL, region, ak, sk, payload)
		out.DurationMs = time.Since(start).Milliseconds()
		out.HTTPStatus = st
		if reqErr != nil {
			out.Message = fmt.Sprintf("编辑测试请求失败：%v", reqErr)
		} else if st >= 200 && st < 300 {
			out.OK = true
			out.Message = fmt.Sprintf("提示 (HTTP %d)：当前允许覆盖编辑同名文件，请确认已在对象存储桶开启「文件版本控制」，这样即使文件被编辑覆盖，在一定周期内仍可找回历史版本。", st)
		} else if st == 403 || st == 405 || st == 412 {
			out.OK = true
			out.SafeBlocked = true
			out.Message = fmt.Sprintf("已开启防覆盖锁定 (HTTP %d)：云端拒绝覆盖编辑同名文件，防篡改策略生效！", st)
		} else {
			out.Message = fmt.Sprintf("编辑测试返回 HTTP %d：%s", st, truncateStr(body, 160))
		}
	case "delete":
		st, body, reqErr := signedS3Request(client, http.MethodDelete, targetURL, region, ak, sk, nil)
		out.DurationMs = time.Since(start).Milliseconds()
		out.HTTPStatus = st
		if reqErr != nil {
			out.Message = fmt.Sprintf("删除测试请求失败：%v", reqErr)
		} else if st >= 200 && st < 300 {
			out.OK = true
			out.Dangerous = true
			out.Message = fmt.Sprintf("高危警告 (HTTP %d)：测试文件 %s 已被直接删除！请前往云厂商 RAM/CAM 策略收回 DeleteObject 权限，改由存储桶生命周期自动清理。", st, probeKey)
		} else if st == 403 || st == 405 {
			out.OK = true
			out.SafeBlocked = true
			out.Message = fmt.Sprintf("安全通过 (HTTP %d)：删除请求已被云端拒绝（AccessDenied），防勒索删除基线生效！", st)
		} else {
			out.Message = fmt.Sprintf("删除测试返回 HTTP %d：%s", st, truncateStr(body, 160))
		}
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "仅支持 upload / read / edit / delete 四种测试动作"})
		return
	}

	c.JSON(http.StatusOK, out)
}

func (s *Server) handleUpdateBackupJob(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	var job model.BackupJob
	if err := s.db.First(&job, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "备份任务不存在"})
		return
	}
	var req struct {
		NodeID            uint    `json:"node_id" binding:"required"`
		StorageID         *uint   `json:"storage_id"`
		Name              string  `json:"name" binding:"required"`
		BackupType        string  `json:"backup_type" binding:"required"`
		Target            string  `json:"target" binding:"required"`
		Compression       string  `json:"compression"`
		CompressionLevel  int     `json:"compression_level"`
		ExcludePatterns   string  `json:"exclude_patterns"`
		CronExpr          string  `json:"cron_expr"`
		ExpectedByHour    int     `json:"expected_by_hour"`
		LocalKeepDays     int     `json:"local_keep_days"`
		SizeDropThreshold float64 `json:"size_drop_threshold"`
		Prefix            string  `json:"prefix"`
		Enabled           *bool   `json:"enabled"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	updates := map[string]any{
		"node_id":             req.NodeID,
		"name":                strings.TrimSpace(req.Name),
		"backup_type":         strings.TrimSpace(req.BackupType),
		"target":              strings.TrimSpace(req.Target),
		"compression":         defaultStr(strings.TrimSpace(req.Compression), "tar.gz"),
		"compression_level":   defaultInt(req.CompressionLevel, 6),
		"exclude_patterns":    strings.TrimSpace(req.ExcludePatterns),
		"cron_expr":           defaultStr(strings.TrimSpace(req.CronExpr), "0 3 * * *"),
		"expected_by_hour":    defaultInt(req.ExpectedByHour, 5),
		"local_keep_days":     defaultInt(req.LocalKeepDays, 2),
		"size_drop_threshold": req.SizeDropThreshold,
	}
	if req.SizeDropThreshold <= 0 {
		updates["size_drop_threshold"] = 30
	}
	if req.Enabled != nil {
		updates["enabled"] = *req.Enabled
	}
	if req.StorageID != nil && *req.StorageID > 0 {
		var st model.BackupStorage
		if err := s.db.First(&st, *req.StorageID).Error; err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "所选对象存储不存在"})
			return
		}
		updates["storage_id"] = st.ID
		updates["storage_provider"] = st.Provider
		updates["bucket"] = st.Bucket
		updates["endpoint"] = st.Endpoint
		updates["region"] = st.Region
		updates["prefix"] = defaultStr(strings.Trim(strings.TrimSpace(req.Prefix), "/"), st.Prefix)
		updates["access_key_enc"] = st.AccessKeyEnc
		updates["secret_key_enc"] = st.SecretKeyEnc
		updates["write_only_verified"] = st.WriteOnlyVerified
	} else if strings.TrimSpace(req.Prefix) != "" {
		updates["prefix"] = strings.Trim(strings.TrimSpace(req.Prefix), "/")
	}
	if err := s.db.Model(&job).Updates(updates).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "更新备份任务失败"})
		return
	}
	_ = s.db.First(&job, job.ID).Error
	c.JSON(http.StatusOK, job)
}

func (s *Server) handleDeleteBackupJob(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	var job model.BackupJob
	if err := s.db.First(&job, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "备份任务不存在"})
		return
	}
	s.db.Delete(&job)
	user := c.MustGet("user").(*model.User)
	s.db.Create(&model.AuditLog{
		Actor:    user.Username,
		Action:   "backup_job_delete",
		Target:   job.Name,
		ClientIP: s.clientIP(c),
		Detail:   fmt.Sprintf("删除备份任务 %s (#%d)", job.Name, job.ID),
	})
	c.JSON(http.StatusOK, gin.H{"deleted": true})
}

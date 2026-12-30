package alert

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// SMSConfig holds decrypted credentials for real SMS delivery via Aliyun, Tencent Cloud, or Webhook.
type SMSConfig struct {
	Provider        string // aliyun | tencent | webhook
	AccessKeyID     string
	AccessKeySecret string
	SignName        string
	TemplateCode    string
	TencentAppID    string
	WebhookURL      string
	AliyunEndpoint  string // optional override for isolated tests
	TencentEndpoint string // optional override for isolated tests
}

// SendSMSCode dispatches a real 6-digit verification code via Aliyun Dysmsapi, Tencent Cloud SMS, or Webhook.
func SendSMSCode(ctx context.Context, cfg SMSConfig, phone, code string) error {
	phone = strings.TrimSpace(phone)
	if phone == "" {
		return fmt.Errorf("接收手机号不能为空")
	}
	switch strings.ToLower(strings.TrimSpace(cfg.Provider)) {
	case "aliyun":
		return sendAliyunSMS(ctx, cfg, phone, code)
	case "tencent", "tencent_sms":
		return sendTencentSMS(ctx, cfg, phone, code)
	case "webhook":
		return sendWebhookSMS(ctx, cfg, phone, code)
	default:
		return fmt.Errorf("不支持的短信通道类型: %s", cfg.Provider)
	}
}

func sendAliyunSMS(ctx context.Context, cfg SMSConfig, phone, code string) error {
	if strings.TrimSpace(cfg.AccessKeyID) == "" || strings.TrimSpace(cfg.AccessKeySecret) == "" {
		return fmt.Errorf("阿里云短信缺少 AccessKey ID 或 AccessKey Secret")
	}
	if strings.TrimSpace(cfg.SignName) == "" || strings.TrimSpace(cfg.TemplateCode) == "" {
		return fmt.Errorf("阿里云短信缺少短信签名 (SignName) 或模板 Code (TemplateCode)")
	}
	endpoint := strings.TrimSpace(cfg.AliyunEndpoint)
	if endpoint == "" {
		endpoint = "https://dysmsapi.aliyuncs.com/"
	}

	nonceBytes := make([]byte, 8)
	_, _ = rand.Read(nonceBytes)
	templateParam, _ := json.Marshal(map[string]string{"code": code})

	params := map[string]string{
		"Action":           "SendSms",
		"Version":          "2017-05-25",
		"RegionId":         "cn-hangzhou",
		"Format":           "JSON",
		"AccessKeyId":      strings.TrimSpace(cfg.AccessKeyID),
		"SignatureMethod":  "HMAC-SHA1",
		"Timestamp":        time.Now().UTC().Format("2006-01-02T15:04:05Z"),
		"SignatureVersion": "1.0",
		"SignatureNonce":   hex.EncodeToString(nonceBytes),
		"PhoneNumbers":     phone,
		"SignName":         strings.TrimSpace(cfg.SignName),
		"TemplateCode":     strings.TrimSpace(cfg.TemplateCode),
		"TemplateParam":    string(templateParam),
	}

	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, aliyunSMSEncode(k)+"="+aliyunSMSEncode(params[k]))
	}
	canonicalQuery := strings.Join(parts, "&")
	stringToSign := "POST&%2F&" + aliyunSMSEncode(canonicalQuery)

	mac := hmac.New(sha1.New, []byte(strings.TrimSpace(cfg.AccessKeySecret)+"&"))
	mac.Write([]byte(stringToSign))
	sig := base64.StdEncoding.EncodeToString(mac.Sum(nil))

	bodyStr := canonicalQuery + "&Signature=" + aliyunSMSEncode(sig)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(bodyStr))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	client := &http.Client{Timeout: 12 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("请求阿里云短信接口失败: %w", err)
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var res struct {
		Code      string `json:"Code"`
		Message   string `json:"Message"`
		RequestId string `json:"RequestId"`
	}
	_ = json.Unmarshal(raw, &res)
	if resp.StatusCode >= 300 || !strings.EqualFold(res.Code, "OK") {
		if res.Code != "" || res.Message != "" {
			return fmt.Errorf("阿里云短信发送失败 (%s): %s", res.Code, res.Message)
		}
		return fmt.Errorf("阿里云短信返回 HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return nil
}

func aliyunSMSEncode(s string) string {
	enc := url.QueryEscape(s)
	enc = strings.ReplaceAll(enc, "+", "%20")
	enc = strings.ReplaceAll(enc, "*", "%2A")
	enc = strings.ReplaceAll(enc, "%7E", "~")
	return enc
}

func sendTencentSMS(ctx context.Context, cfg SMSConfig, phone, code string) error {
	if strings.TrimSpace(cfg.AccessKeyID) == "" || strings.TrimSpace(cfg.AccessKeySecret) == "" {
		return fmt.Errorf("腾讯云短信缺少 SecretId 或 SecretKey")
	}
	if strings.TrimSpace(cfg.TencentAppID) == "" || strings.TrimSpace(cfg.SignName) == "" || strings.TrimSpace(cfg.TemplateCode) == "" {
		return fmt.Errorf("腾讯云短信缺少 SmsSdkAppId、短信签名或模板 ID")
	}

	e164Phone := phone
	if !strings.HasPrefix(e164Phone, "+") {
		e164Phone = "+86" + strings.TrimPrefix(e164Phone, "86")
	}

	endpoint := strings.TrimSpace(cfg.TencentEndpoint)
	host := "sms.tencentcloudapi.com"
	if endpoint == "" {
		endpoint = "https://" + host
	} else if u, err := url.Parse(endpoint); err == nil && u.Host != "" {
		host = u.Host
	}

	payloadObj := map[string]any{
		"PhoneNumberSet":   []string{e164Phone},
		"SmsSdkAppId":      strings.TrimSpace(cfg.TencentAppID),
		"SignName":         strings.TrimSpace(cfg.SignName),
		"TemplateId":       strings.TrimSpace(cfg.TemplateCode),
		"TemplateParamSet": []string{code},
	}
	payloadBytes, _ := json.Marshal(payloadObj)

	service := "sms"
	action := "SendSms"
	version := "2021-01-11"
	now := time.Now().UTC()
	ts := now.Unix()
	date := now.Format("2006-01-02")

	hashedPayload := smsSHA256Hex(payloadBytes)
	canonicalHeaders := fmt.Sprintf("content-type:application/json; charset=utf-8\nhost:%s\nx-tc-action:%s\n", host, strings.ToLower(action))
	signedHeaders := "content-type;host;x-tc-action"
	canonicalRequest := fmt.Sprintf("POST\n/\n\n%s\n%s\n%s", canonicalHeaders, signedHeaders, hashedPayload)

	credentialScope := fmt.Sprintf("%s/%s/tc3_request", date, service)
	stringToSign := fmt.Sprintf("TC3-HMAC-SHA256\n%d\n%s\n%s", ts, credentialScope, smsSHA256Hex([]byte(canonicalRequest)))

	secretDate := smsHMACSHA256([]byte("TC3"+strings.TrimSpace(cfg.AccessKeySecret)), date)
	secretService := smsHMACSHA256(secretDate, service)
	secretSigning := smsHMACSHA256(secretService, "tc3_request")
	signature := hex.EncodeToString(smsHMACSHA256(secretSigning, stringToSign))

	authHeader := fmt.Sprintf("TC3-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		strings.TrimSpace(cfg.AccessKeyID), credentialScope, signedHeaders, signature)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payloadBytes))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", authHeader)
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("Host", host)
	req.Header.Set("X-TC-Action", action)
	req.Header.Set("X-TC-Version", version)
	req.Header.Set("X-TC-Timestamp", fmt.Sprintf("%d", ts))
	req.Header.Set("X-TC-Region", "ap-guangzhou")

	client := &http.Client{Timeout: 12 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("请求腾讯云短信接口失败: %w", err)
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var res struct {
		Response struct {
			Error *struct {
				Code    string `json:"Code"`
				Message string `json:"Message"`
			} `json:"Error"`
			SendStatusSet []struct {
				Code    string `json:"Code"`
				Message string `json:"Message"`
			} `json:"SendStatusSet"`
		} `json:"Response"`
	}
	_ = json.Unmarshal(raw, &res)
	if resp.StatusCode >= 300 {
		return fmt.Errorf("腾讯云短信返回 HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if res.Response.Error != nil {
		return fmt.Errorf("腾讯云短信发送失败 (%s): %s", res.Response.Error.Code, res.Response.Error.Message)
	}
	if len(res.Response.SendStatusSet) > 0 && !strings.EqualFold(res.Response.SendStatusSet[0].Code, "Ok") {
		st := res.Response.SendStatusSet[0]
		return fmt.Errorf("腾讯云短信回执失败 (%s): %s", st.Code, st.Message)
	}
	return nil
}

func sendWebhookSMS(ctx context.Context, cfg SMSConfig, phone, code string) error {
	target := strings.TrimSpace(cfg.WebhookURL)
	if target == "" {
		return fmt.Errorf("自定义短信 Webhook URL 不能为空")
	}
	body, _ := json.Marshal(map[string]any{
		"phone":    phone,
		"code":     code,
		"message":  fmt.Sprintf("【%s】您的安全验证码为 %s，5 分钟内有效，切勿泄露。", defaultSMSSign(cfg.SignName), code),
		"sent_at":  time.Now().Format(time.RFC3339),
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("请求短信 Webhook 失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("短信 Webhook 返回 HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return nil
}

func defaultSMSSign(s string) string {
	if strings.TrimSpace(s) == "" {
		return "AegisOps"
	}
	return strings.TrimSpace(s)
}

func smsSHA256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func smsHMACSHA256(key []byte, msg string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(msg))
	return h.Sum(nil)
}

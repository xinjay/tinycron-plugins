package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/xinjay/TinyCron/sdk"
)

const defaultCFBaseURL = "https://api.cloudflare.com/client/v4"

type cachedState struct {
	IP        string `json:"ip"`
	UpdatedAt string `json:"updated_at"`
}

func main() {
	sdk.Run(func(ctx context.Context, in *sdk.Input, log *sdk.Logger) error {
		return runDDNS(ctx, in, log, defaultCFBaseURL, sdk.NewHTTPClient(15*time.Second))
	})
}

func runDDNS(ctx context.Context, in *sdk.Input, log *sdk.Logger, cfBaseURL string, client *http.Client) error {
	zoneID := strings.TrimSpace(in.GetString("zone_id", ""))
	recordName := strings.TrimSpace(in.GetString("record_name", ""))
	recordType := strings.ToUpper(strings.TrimSpace(in.GetString("record_type", "A")))
	ipEchoURL := strings.TrimSpace(in.GetString("ip_echo_url", "https://api.ipify.org"))
	if recordType == "AAAA" && (ipEchoURL == "" || ipEchoURL == "https://api.ipify.org") {
		ipEchoURL = "https://api6.ipify.org"
	} else if ipEchoURL == "" {
		ipEchoURL = "https://api.ipify.org"
	}
	ttl := in.GetInt("ttl", 120)
	if ttl <= 0 {
		ttl = 1
	}
	proxied := in.GetBool("proxied", false)
	force := in.GetBool("force_update", false)
	apiToken := strings.TrimSpace(in.GetSecret("api_token", ""))

	if zoneID == "" || recordName == "" || apiToken == "" {
		return fmt.Errorf("缺少必填参数 zone_id / record_name / secrets.api_token")
	}

	curIP, err := fetchPublicIP(ctx, client, ipEchoURL, recordType)
	if err != nil {
		return fmt.Errorf("获取当前公网 IP 失败: %w", err)
	}
	log.Info("探测到当前公网 IP", sdk.F("ip", curIP), sdk.F("type", recordType))

	stateKey := fmt.Sprintf("state_%s_%s.json", recordType, strings.ReplaceAll(recordName, "/", "_"))
	if !force && in.DataDir != "" {
		var prev cachedState
		if ok, err := in.State().LoadJSON(stateKey, &prev); err == nil && ok && prev.IP == curIP {
			log.Summary(fmt.Sprintf("IP 未变化 (%s)，跳过更新", curIP))
			return fmt.Errorf("%w: IP=%s 未变动", sdk.ErrSkipped, curIP)
		}
	}

	recID, recContent, err := findDNSRecord(ctx, client, cfBaseURL, zoneID, recordType, recordName, apiToken)
	if err != nil {
		return err
	}

	if recID != "" && recContent == curIP && !force {
		if in.DataDir != "" {
			_ = in.State().SaveJSON(stateKey, cachedState{IP: curIP, UpdatedAt: time.Now().UTC().Format(time.RFC3339)})
		}
		log.Summary(fmt.Sprintf("Cloudflare 解析已匹配 (%s -> %s)，跳过写入", recordName, curIP))
		return fmt.Errorf("%w: 远端记录已是 %s", sdk.ErrSkipped, curIP)
	}

	if err := upsertDNSRecord(ctx, client, cfBaseURL, zoneID, recID, recordType, recordName, curIP, ttl, proxied, apiToken); err != nil {
		return err
	}

	if in.DataDir != "" {
		_ = in.State().SaveJSON(stateKey, cachedState{IP: curIP, UpdatedAt: time.Now().UTC().Format(time.RFC3339)})
	}
	log.Summary(fmt.Sprintf("DDNS 更新成功: %s (%s) -> %s", recordName, recordType, curIP))
	return nil
}

func fetchPublicIP(ctx context.Context, client *http.Client, echoURL, recordType string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, echoURL, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return "", err
	}
	text := strings.TrimSpace(string(raw))
	if strings.HasPrefix(text, "{") {
		var obj map[string]any
		if json.Unmarshal(raw, &obj) == nil {
			if v, ok := obj["ip"].(string); ok {
				text = strings.TrimSpace(v)
			}
		}
	}
	ip := net.ParseIP(text)
	if ip == nil {
		return "", fmt.Errorf("无效 IP 响应 %q", text)
	}
	if recordType == "A" && ip.To4() == nil {
		return "", fmt.Errorf("期望 IPv4 (A)，实际获得 %s", text)
	}
	if recordType == "AAAA" && ip.To4() != nil {
		return "", fmt.Errorf("期望 IPv6 (AAAA)，实际获得 %s", text)
	}
	return ip.String(), nil
}

func findDNSRecord(ctx context.Context, client *http.Client, baseURL, zoneID, recordType, recordName, token string) (id, content string, err error) {
	q := url.Values{}
	q.Set("type", recordType)
	q.Set("name", recordName)
	endpoint := fmt.Sprintf("%s/zones/%s/dns_records?%s", strings.TrimRight(baseURL, "/"), url.PathEscape(zoneID), q.Encode())

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()

	rawBody, readErr := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if readErr != nil {
		return "", "", fmt.Errorf("读取 Cloudflare 响应失败 (HTTP %d): %w", resp.StatusCode, readErr)
	}
	var body struct {
		Success bool `json:"success"`
		Result  []struct {
			ID      string `json:"id"`
			Content string `json:"content"`
		} `json:"result"`
		Errors []any `json:"errors"`
	}
	if err := json.Unmarshal(rawBody, &body); err != nil {
		snippet := strings.TrimSpace(string(rawBody))
		if len(snippet) > 160 {
			snippet = snippet[:160]
		}
		return "", "", fmt.Errorf("解析 Cloudflare 响应失败 (HTTP %d): %w (%s)", resp.StatusCode, err, snippet)
	}
	if resp.StatusCode >= 300 || !body.Success {
		return "", "", fmt.Errorf("查询 Cloudflare DNS 失败 (HTTP %d): %v", resp.StatusCode, body.Errors)
	}
	if len(body.Result) == 0 {
		return "", "", nil
	}
	return body.Result[0].ID, body.Result[0].Content, nil
}

func upsertDNSRecord(ctx context.Context, client *http.Client, baseURL, zoneID, recID, recordType, recordName, ip string, ttl int, proxied bool, token string) error {
	method := http.MethodPost
	endpoint := fmt.Sprintf("%s/zones/%s/dns_records", strings.TrimRight(baseURL, "/"), url.PathEscape(zoneID))
	if recID != "" {
		method = http.MethodPatch
		endpoint += "/" + url.PathEscape(recID)
	}
	payload, _ := json.Marshal(map[string]any{
		"type":    recordType,
		"name":    recordName,
		"content": ip,
		"ttl":     ttl,
		"proxied": proxied,
	})
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	rawBody, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	var body struct {
		Success bool  `json:"success"`
		Errors  []any `json:"errors"`
	}
	if err := json.Unmarshal(rawBody, &body); err != nil {
		snippet := strings.TrimSpace(string(rawBody))
		if len(snippet) > 160 {
			snippet = snippet[:160]
		}
		return fmt.Errorf("更新 Cloudflare DNS 返回非 JSON (HTTP %d): %s", resp.StatusCode, snippet)
	}
	if resp.StatusCode >= 300 || !body.Success {
		return fmt.Errorf("更新 Cloudflare DNS 失败 (HTTP %d): %v", resp.StatusCode, body.Errors)
	}
	return nil
}

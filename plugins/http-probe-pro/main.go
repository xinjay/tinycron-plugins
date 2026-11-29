package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/xinjay/TinyCron/sdk"
)

const maxProbeBodyBytes = 512 * 1024

func main() {
	sdk.Run(func(ctx context.Context, in *sdk.Input, log *sdk.Logger) error {
		return runProbe(ctx, in, log, sdk.NewHTTPClient(20*time.Second))
	})
}

func runProbe(ctx context.Context, in *sdk.Input, log *sdk.Logger, client *http.Client) error {
	targetURL := strings.TrimSpace(in.GetString("url", ""))
	if targetURL == "" {
		return fmt.Errorf("缺少必填参数 url")
	}
	method := strings.ToUpper(strings.TrimSpace(in.GetString("method", "GET")))
	headersRaw := strings.TrimSpace(in.GetString("headers_json", ""))
	bodyText := in.GetString("body", "")
	expectStatus := in.GetInt("expect_status", 200)
	expectContains := in.GetString("expect_contains", "")
	maxLatencyMs := in.GetInt("max_latency_ms", 0)
	authHeader := strings.TrimSpace(in.GetSecret("auth_header", ""))

	var bodyReader io.Reader
	if bodyText != "" && method != http.MethodGet && method != http.MethodHead {
		bodyReader = strings.NewReader(bodyText)
	}
	req, err := http.NewRequestWithContext(ctx, method, targetURL, bodyReader)
	if err != nil {
		return fmt.Errorf("构造请求失败: %w", err)
	}
	req.Header.Set("User-Agent", "TinyCron-HTTP-Probe-Pro/0.1.0")

	if headersRaw != "" {
		var hdrs map[string]string
		if err := json.Unmarshal([]byte(headersRaw), &hdrs); err != nil {
			return fmt.Errorf("headers_json 必须是合法 JSON 字符串对象: %w", err)
		}
		for k, v := range hdrs {
			req.Header.Set(k, v)
		}
	}
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}

	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("请求失败: %w", err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxProbeBodyBytes))
	if err != nil {
		return fmt.Errorf("读取响应体失败: %w", err)
	}
	latencyMs := time.Since(start).Milliseconds()

	log.Info("HTTP 拨测完成",
		sdk.F("url", targetURL),
		sdk.F("method", method),
		sdk.F("status", resp.StatusCode),
		sdk.F("latency_ms", latencyMs),
		sdk.F("bytes", len(respBytes)),
	)

	if expectStatus > 0 && resp.StatusCode != expectStatus {
		return fmt.Errorf("状态码不符: 期望 %d，实际 %d", expectStatus, resp.StatusCode)
	}
	if maxLatencyMs > 0 && latencyMs > int64(maxLatencyMs) {
		return fmt.Errorf("响应耗时 %dms 超过阈值 %dms", latencyMs, maxLatencyMs)
	}
	if expectContains != "" && !strings.Contains(string(respBytes), expectContains) {
		return fmt.Errorf("响应正文未包含期望关键字 %q", expectContains)
	}

	log.Summary(fmt.Sprintf("%s %d (%dms)", method, resp.StatusCode, latencyMs))
	return nil
}

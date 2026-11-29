package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/xinjay/TinyCron/sdk"
)

func TestCFDDNSUpdateAndSkipCache(t *testing.T) {
	currentDNS := "1.1.1.1"
	patchCalls := 0

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/ip":
			_, _ = w.Write([]byte("203.0.113.88\n"))
		case r.Method == http.MethodGet && r.URL.Path == "/zones/z123/dns_records":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result": []map[string]any{
					{"id": "rec1", "content": currentDNS},
				},
			})
		case r.Method == http.MethodPatch && r.URL.Path == "/zones/z123/dns_records/rec1":
			patchCalls++
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			currentDNS, _ = body["content"].(string)
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	dataDir := t.TempDir()
	in := &sdk.Input{
		DataDir: dataDir,
		Config: map[string]any{
			"zone_id":     "z123",
			"record_name": "home.example.com",
			"record_type": "A",
			"ip_echo_url": ts.URL + "/ip",
			"ttl":         120,
			"proxied":     false,
		},
		Secrets: map[string]any{"api_token": "cf-secret-token"},
	}

	var buf bytes.Buffer
	log := sdk.NewLogger(&buf)

	// 第一次应触发 PATCH 更新
	if err := runDDNS(context.Background(), in, log, ts.URL, ts.Client()); err != nil {
		t.Fatalf("first ddns failed: %v", err)
	}
	if patchCalls != 1 || currentDNS != "203.0.113.88" {
		t.Fatalf("expected 1 patch updating DNS to 203.0.113.88, got calls=%d dns=%s", patchCalls, currentDNS)
	}

	// 第二次 IP 未变，应命中缓存返回 sdk.ErrSkipped (退出码 78)
	err := runDDNS(context.Background(), in, log, ts.URL, ts.Client())
	if !errors.Is(err, sdk.ErrSkipped) {
		t.Fatalf("expected ErrSkipped on cached unchanged IP, got %v", err)
	}
	if patchCalls != 1 {
		t.Fatalf("expected zero extra patch calls when cached, got %d", patchCalls)
	}
}

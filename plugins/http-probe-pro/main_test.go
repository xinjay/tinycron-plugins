package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/xinjay/TinyCron/sdk"
)

func TestHTTPProbeProAssertions(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer secret123" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("unauthorized"))
			return
		}
		if r.Header.Get("X-Custom") != "tinycron" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"healthy"}`))
	}))
	defer ts.Close()

	var buf bytes.Buffer
	log := sdk.NewLogger(&buf)

	okIn := &sdk.Input{
		Config: map[string]any{
			"url":             ts.URL,
			"method":          "GET",
			"headers_json":    `{"X-Custom":"tinycron"}`,
			"expect_status":   200,
			"expect_contains": `"healthy"`,
		},
		Secrets: map[string]any{"auth_header": "Bearer secret123"},
	}
	if err := runProbe(context.Background(), okIn, log, ts.Client()); err != nil {
		t.Fatalf("expected probe pass, got %v", err)
	}

	badBodyIn := &sdk.Input{
		Config: map[string]any{
			"url":             ts.URL,
			"method":          "GET",
			"headers_json":    `{"X-Custom":"tinycron"}`,
			"expect_status":   200,
			"expect_contains": "not-found-keyword",
		},
		Secrets: map[string]any{"auth_header": "Bearer secret123"},
	}
	if err := runProbe(context.Background(), badBodyIn, log, ts.Client()); err == nil {
		t.Fatalf("expected body assertion failure")
	}
}

package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xinjay/TinyCron/sdk"
)

func TestChunkedEncryptDecryptRoundtripAndTamper(t *testing.T) {
	// 构造跨多个 64KB 分块的随机/重复测试数据 (~150KB)
	plainData := bytes.Repeat([]byte("TinyCron-S3-Backup-Payload-0123456789ABCDEF\n"), 3500)
	tmpDir := t.TempDir()
	inPath := filepath.Join(tmpDir, "plain.bin")
	encPath := filepath.Join(tmpDir, "plain.bin.enc")
	if err := os.WriteFile(inPath, plainData, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := encryptFileStreaming(inPath, encPath, "super-secret-pass"); err != nil {
		t.Fatalf("encryptFileStreaming failed: %v", err)
	}

	encBytes, err := os.ReadFile(encPath)
	if err != nil {
		t.Fatal(err)
	}

	var outBuf bytes.Buffer
	if err := decryptStream(bytes.NewReader(encBytes), &outBuf, "super-secret-pass"); err != nil {
		t.Fatalf("decryptStream failed: %v", err)
	}
	if !bytes.Equal(outBuf.Bytes(), plainData) {
		t.Fatalf("decrypted content mismatch: got %d bytes, want %d bytes", outBuf.Len(), len(plainData))
	}

	// 错误口令必须失败
	var wrongBuf bytes.Buffer
	if err := decryptStream(bytes.NewReader(encBytes), &wrongBuf, "wrong-pass"); err == nil {
		t.Fatalf("expected error on wrong passphrase")
	}

	// 篡改密文或截断末帧必须失败
	tampered := append([]byte(nil), encBytes...)
	tampered[len(tampered)-5] ^= 0xFF
	if err := decryptStream(bytes.NewReader(tampered), &wrongBuf, "super-secret-pass"); err == nil {
		t.Fatalf("expected error on tampered ciphertext")
	}
	if err := decryptStream(bytes.NewReader(encBytes[:len(encBytes)/2]), &wrongBuf, "super-secret-pass"); err == nil {
		t.Fatalf("expected error on truncated ciphertext")
	}
}

func TestS3BackupEndToEndExcludeEncryptAndRotation(t *testing.T) {
	// 1. 准备测试源目录（含被排除的 logs/ 与普通文件）
	srcDir := filepath.Join(t.TempDir(), "appdata")
	_ = os.MkdirAll(filepath.Join(srcDir, "logs"), 0o755)
	_ = os.WriteFile(filepath.Join(srcDir, "tinycron.db"), []byte("sqlite-payload-demo"), 0o644)
	_ = os.WriteFile(filepath.Join(srcDir, "logs", "debug.log"), []byte("ignore-me"), 0o644)

	// 2. 启动内存模拟 S3 / R2 服务端（预置 2 份旧备份 + 1 个无关文件）
	var mu sync.Mutex
	objects := map[string]struct {
		data []byte
		mod  time.Time
	}{
		"bak/backup-20261101-010000Z.tar.gz.enc": {data: []byte("old1"), mod: time.Now().Add(-72 * time.Hour)},
		"bak/backup-20261102-010000Z.tar.gz.enc": {data: []byte("old2"), mod: time.Now().Add(-48 * time.Hour)},
		"bak/unrelated-note.txt":                 {data: []byte("keep-me"), mod: time.Now().Add(-96 * time.Hour)},
	}
	var lastAuth string

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		lastAuth = r.Header.Get("Authorization")
		if !strings.HasPrefix(lastAuth, "AWS4-HMAC-SHA256 ") || r.Header.Get("x-amz-content-sha256") == "" {
			w.WriteHeader(http.StatusForbidden)
			return
		}

		// Path-style URL: /my-bucket/...
		trimmed := strings.TrimPrefix(r.URL.Path, "/my-bucket")
		key := strings.TrimLeft(trimmed, "/")

		switch r.Method {
		case http.MethodPut:
			body, _ := io.ReadAll(r.Body)
			objects[key] = struct {
				data []byte
				mod  time.Time
			}{data: body, mod: time.Now().UTC()}
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			prefix := r.URL.Query().Get("prefix")
			type itemXML struct {
				Key          string `xml:"Key"`
				LastModified string `xml:"LastModified"`
			}
			var list []itemXML
			for k, v := range objects {
				if strings.HasPrefix(k, prefix) {
					list = append(list, itemXML{Key: k, LastModified: v.mod.UTC().Format(time.RFC3339)})
				}
			}
			sort.Slice(list, func(i, j int) bool { return list[i].Key < list[j].Key })
			_ = xml.NewEncoder(w).Encode(struct {
				XMLName     xml.Name  `xml:"ListBucketResult"`
				IsTruncated bool      `xml:"IsTruncated"`
				Contents    []itemXML `xml:"Contents"`
			}{Contents: list})
		case http.MethodDelete:
			delete(objects, key)
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer ts.Close()

	in := &sdk.Input{
		Config: map[string]any{
			"endpoint":         ts.URL,
			"region":           "auto",
			"bucket":           "my-bucket",
			"prefix":           "bak/",
			"use_path_style":   true,
			"source_paths":     srcDir,
			"exclude_patterns": "logs/*",
			"keep_last":        2,
			"max_archive_mb":   10,
		},
		Secrets: map[string]any{
			"access_key_id":      "AKIA_TEST",
			"secret_access_key":  "SECRET_TEST",
			"encrypt_passphrase": "backup-passphrase",
		},
	}

	var logBuf bytes.Buffer
	log := sdk.NewLogger(&logBuf)
	if err := runBackup(context.Background(), in, log, ts.Client()); err != nil {
		t.Fatalf("runBackup failed: %v\nlogs:\n%s", err, logBuf.String())
	}

	mu.Lock()
	defer mu.Unlock()

	// 应保留无关文件 + 最新2份 backup-*（old1 应被轮转删除）
	if _, ok := objects["bak/unrelated-note.txt"]; !ok {
		t.Fatalf("unrelated file should never be deleted by rotation")
	}
	if _, ok := objects["bak/backup-20261101-010000Z.tar.gz.enc"]; ok {
		t.Fatalf("oldest backup should have been rotated out")
	}

	var uploaded []byte
	for k, v := range objects {
		if strings.HasPrefix(k, "bak/backup-") && k != "bak/backup-20261102-010000Z.tar.gz.enc" {
			uploaded = v.data
		}
	}
	if len(uploaded) == 0 {
		t.Fatalf("expected newly uploaded encrypted archive, objects=%v", keysOf(objects))
	}

	// 验证上传到 S3 的密文能够完整解密并解压出 tinycron.db，且不包含 logs/debug.log
	var tarGzBuf bytes.Buffer
	if err := decryptStream(bytes.NewReader(uploaded), &tarGzBuf, "backup-passphrase"); err != nil {
		t.Fatalf("decrypt uploaded object failed: %v", err)
	}
	gr, err := gzip.NewReader(&tarGzBuf)
	if err != nil {
		t.Fatal(err)
	}
	defer gr.Close()
	tr := tar.NewReader(gr)
	var files []string
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, hdr.Name)
	}
	if len(files) != 1 || !strings.HasSuffix(files[0], "/tinycron.db") {
		t.Fatalf("expected only tinycron.db in archive (logs excluded), got: %v", files)
	}
}

func keysOf[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

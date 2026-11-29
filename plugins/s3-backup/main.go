package main

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/xinjay/TinyCron/sdk"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "decrypt" {
		os.Exit(runDecryptCLI(os.Args[2:]))
	}
	sdk.Run(func(ctx context.Context, in *sdk.Input, log *sdk.Logger) error {
		return runBackup(ctx, in, log, sdk.NewHTTPClient(120*time.Second))
	})
}

func runDecryptCLI(args []string) int {
	fs := flag.NewFlagSet("decrypt", flag.ContinueOnError)
	inPath := fs.String("in", "", "加密备份文件路径 (.tar.gz.enc)")
	outPath := fs.String("out", "", "解密输出文件路径 (.tar.gz)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *inPath == "" || *outPath == "" {
		fmt.Fprintln(os.Stderr, "用法: echo '<口令>' | ./s3-backup decrypt -in backup.tar.gz.enc -out backup.tar.gz")
		return 2
	}
	passBytes, err := io.ReadAll(io.LimitReader(os.Stdin, 4096))
	if err != nil {
		fmt.Fprintf(os.Stderr, "读取标准输入口令失败: %v\n", err)
		return 1
	}
	pass := strings.TrimRight(string(passBytes), "\r\n")
	if pass == "" {
		fmt.Fprintln(os.Stderr, "错误: 标准输入口令为空")
		return 2
	}

	inFile, err := os.Open(*inPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "打开输入文件失败: %v\n", err)
		return 1
	}
	defer inFile.Close()

	outFile, err := os.OpenFile(*outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		fmt.Fprintf(os.Stderr, "创建输出文件失败: %v\n", err)
		return 1
	}
	if err := decryptStream(inFile, outFile, pass); err != nil {
		_ = outFile.Close()
		_ = os.Remove(*outPath)
		fmt.Fprintf(os.Stderr, "解密失败: %v\n", err)
		return 1
	}
	if err := outFile.Close(); err != nil {
		fmt.Fprintf(os.Stderr, "写入输出文件失败: %v\n", err)
		return 1
	}
	fmt.Printf("解密成功: %s\n", *outPath)
	return 0
}

func runBackup(ctx context.Context, in *sdk.Input, log *sdk.Logger, httpClient *http.Client) error {
	endpoint := strings.TrimSpace(in.GetString("endpoint", ""))
	region := strings.TrimSpace(in.GetString("region", "auto"))
	bucket := strings.TrimSpace(in.GetString("bucket", ""))
	prefix := normalizePrefix(in.GetString("prefix", "tinycron-backups/"))
	usePathStyle := in.GetBool("use_path_style", true)
	sources := parseList(in.GetString("source_paths", ""))
	excludes := parseList(in.GetString("exclude_patterns", "logs/*\n*.tmp\n.bak-*"))
	keepLast := in.GetInt("keep_last", 7)
	maxArchiveMB := in.GetInt("max_archive_mb", 100)

	accessKey := strings.TrimSpace(in.GetSecret("access_key_id", ""))
	secretKey := strings.TrimSpace(in.GetSecret("secret_access_key", ""))
	passphrase := in.GetSecret("encrypt_passphrase", "")

	if !strings.HasPrefix(endpoint, "https://") && !strings.HasPrefix(endpoint, "http://") {
		return fmt.Errorf("endpoint 必须为完整的 http/https 地址: %q", endpoint)
	}
	if bucket == "" || accessKey == "" || secretKey == "" {
		return errors.New("缺少必填参数 bucket 或 secrets (access_key_id / secret_access_key)")
	}
	if len(sources) == 0 {
		return errors.New("未提供任何待备份路径 source_paths")
	}
	if region == "" {
		region = "auto"
	}
	if maxArchiveMB <= 0 {
		maxArchiveMB = 100
	}
	maxBytes := int64(maxArchiveMB) * 1024 * 1024

	workDir, err := os.MkdirTemp("", "tc-s3-bak-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(workDir)

	stamp := time.Now().UTC().Format("20060102-150405Z")
	tarGzPath := filepath.Join(workDir, fmt.Sprintf("backup-%s.tar.gz", stamp))
	fileCount, err := createTarGzArchive(ctx, sources, excludes, tarGzPath, maxBytes)
	if err != nil {
		return fmt.Errorf("打包归档失败: %w", err)
	}

	uploadPath := tarGzPath
	objectName := fmt.Sprintf("backup-%s.tar.gz", stamp)
	contentType := "application/gzip"
	encrypted := false

	if passphrase != "" {
		encPath := tarGzPath + ".enc"
		if err := encryptFileStreaming(tarGzPath, encPath, passphrase); err != nil {
			return fmt.Errorf("加密备份归档失败: %w", err)
		}
		_ = os.Remove(tarGzPath)
		uploadPath = encPath
		objectName += ".enc"
		contentType = "application/octet-stream"
		encrypted = true
	} else {
		log.Warn("未设置 encrypt_passphrase，备份将以未加密 .tar.gz 形式上传（若含数据库请谨防对象存储凭据泄漏）")
	}

	objectKey := prefix + objectName
	client := &s3Client{
		endpoint:     endpoint,
		region:       region,
		bucket:       bucket,
		usePathStyle: usePathStyle,
		accessKey:    accessKey,
		secretKey:    secretKey,
		httpClient:   httpClient,
	}

	sizeBytes, shaHex, err := client.PutFile(ctx, objectKey, uploadPath, contentType)
	if err != nil {
		return err
	}

	log.Info("备份上传完成",
		sdk.F("object_key", objectKey),
		sdk.F("files", fileCount),
		sdk.F("size_bytes", sizeBytes),
		sdk.F("sha256", shaHex),
		sdk.F("encrypted", encrypted),
	)

	deleted := 0
	if keepLast > 0 {
		deleted, err = rotateBackups(ctx, client, prefix, keepLast)
		if err != nil {
			return fmt.Errorf("备份已上传 (%s)，但旧备份轮转清理失败: %w", objectKey, err)
		}
		if deleted > 0 {
			log.Info("已轮转清理旧备份", sdk.F("deleted", deleted), sdk.F("keep_last", keepLast))
		}
	}

	log.Summary(fmt.Sprintf("已备份 %d 个文件 (%.2f MB, encrypted=%v) -> %s (清理旧备份 %d 份)",
		fileCount, float64(sizeBytes)/(1024*1024), encrypted, objectKey, deleted))
	return nil
}

type limitWriter struct {
	w   io.Writer
	rem int64
}

func (l *limitWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > l.rem {
		return 0, fmt.Errorf("归档输出体积超出 max_archive_mb 上限")
	}
	n, err := l.w.Write(p)
	l.rem -= int64(n)
	return n, err
}

func createTarGzArchive(ctx context.Context, sources, excludes []string, outPath string, maxBytes int64) (int, error) {
	outFile, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return 0, err
	}
	lw := &limitWriter{w: outFile, rem: maxBytes}
	gw := gzip.NewWriter(lw)
	tw := tar.NewWriter(gw)

	fileCount := 0
	writeErr := func() error {
		seenNames := make(map[string]int)
		for _, src := range sources {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			cleanSrc := filepath.Clean(src)
			info, err := os.Lstat(cleanSrc)
			if err != nil {
				return fmt.Errorf("访问路径 %q 失败: %w", src, err)
			}
			if info.Mode()&os.ModeSymlink != 0 {
				continue
			}

			base := filepath.Base(cleanSrc)
			if base == "" || base == "." || base == string(filepath.Separator) {
				base = "root"
			}
			seenNames[base]++
			if seenNames[base] > 1 {
				base = fmt.Sprintf("%s_%d", base, seenNames[base])
			}

			if !info.IsDir() {
				if !info.Mode().IsRegular() || isExcluded(base, excludes) {
					continue
				}
				if err := addFileToTar(tw, cleanSrc, base, info); err != nil {
					return err
				}
				fileCount++
				continue
			}

			err = filepath.WalkDir(cleanSrc, func(p string, d fs.DirEntry, walkErr error) error {
				if walkErr != nil {
					return walkErr
				}
				if ctx.Err() != nil {
					return ctx.Err()
				}
				if d.Type()&os.ModeSymlink != 0 {
					if d.IsDir() {
						return filepath.SkipDir
					}
					return nil
				}
				rel, err := filepath.Rel(cleanSrc, p)
				if err != nil {
					return err
				}
				if rel == "." {
					return nil
				}
				relSlash := filepath.ToSlash(rel)
				if isExcluded(relSlash, excludes) || isExcluded(d.Name(), excludes) {
					if d.IsDir() {
						return filepath.SkipDir
					}
					return nil
				}
				if d.IsDir() {
					return nil
				}
				fi, err := d.Info()
				if err != nil || !fi.Mode().IsRegular() {
					return err
				}
				arcName := filepath.ToSlash(filepath.Join(base, rel))
				if err := addFileToTar(tw, p, arcName, fi); err != nil {
					return err
				}
				fileCount++
				return nil
			})
			if err != nil {
				return err
			}
		}
		if fileCount == 0 {
			return errors.New("筛选排除规则后没有任何可备份的常规文件")
		}
		if err := tw.Close(); err != nil {
			return err
		}
		if err := gw.Close(); err != nil {
			return err
		}
		return outFile.Close()
	}()

	if writeErr != nil {
		_ = outFile.Close()
		_ = os.Remove(outPath)
		return 0, writeErr
	}
	return fileCount, nil
}

func addFileToTar(tw *tar.Writer, diskPath, arcName string, info os.FileInfo) error {
	f, err := os.Open(diskPath)
	if err != nil {
		return err
	}
	defer f.Close()

	// 重新 stat 打开的句柄获取一致大小；实际读取以 header.Size 为上限防活跃日志增长写入截断错位
	curInfo, err := f.Stat()
	if err != nil {
		return err
	}
	size := curInfo.Size()
	hdr := &tar.Header{
		Name:    arcName,
		Mode:    int64(info.Mode().Perm()),
		Size:    size,
		ModTime: curInfo.ModTime().UTC(),
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	written, err := io.CopyN(tw, f, size)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if written < size {
		// 若文件在读取期间被截断，补零凑齐 tar Header 声明长度，保证归档结构合法
		_, err = io.CopyN(tw, zeroReader{}, size-written)
		return err
	}
	return nil
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

func rotateBackups(ctx context.Context, client *s3Client, prefix string, keepLast int) (int, error) {
	objs, err := client.ListObjectsV2(ctx, prefix)
	if err != nil {
		return 0, err
	}
	var managed []s3Object
	for _, o := range objs {
		if isManagedBackupKey(o.Key, prefix) {
			managed = append(managed, o)
		}
	}
	if len(managed) <= keepLast {
		return 0, nil
	}
	sort.Slice(managed, func(i, j int) bool {
		if !managed[i].LastModified.Equal(managed[j].LastModified) {
			return managed[i].LastModified.Before(managed[j].LastModified)
		}
		return managed[i].Key < managed[j].Key
	})

	toDelete := managed[:len(managed)-keepLast]
	deleted := 0
	for _, o := range toDelete {
		if err := client.DeleteObject(ctx, o.Key); err != nil {
			return deleted, err
		}
		deleted++
	}
	return deleted, nil
}

func isManagedBackupKey(fullKey, prefix string) bool {
	if !strings.HasPrefix(fullKey, prefix) {
		return false
	}
	rest := strings.TrimPrefix(fullKey, prefix)
	if rest == "" || strings.Contains(rest, "/") {
		return false
	}
	return strings.HasPrefix(rest, "backup-") && (strings.HasSuffix(rest, ".tar.gz") || strings.HasSuffix(rest, ".tar.gz.enc"))
}

func isExcluded(rel string, patterns []string) bool {
	for _, pat := range patterns {
		if pat == "" {
			continue
		}
		if strings.HasSuffix(pat, "/*") {
			dir := strings.TrimSuffix(pat, "/*")
			if rel == dir || strings.HasPrefix(rel, dir+"/") {
				return true
			}
		}
		if ok, _ := filepath.Match(pat, rel); ok {
			return true
		}
	}
	return false
}

func parseList(raw string) []string {
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '\n' || r == '\r'
	})
	var out []string
	for _, f := range fields {
		s := strings.TrimSpace(f)
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

func normalizePrefix(p string) string {
	clean := strings.Trim(strings.TrimSpace(p), "/")
	if clean == "" {
		return ""
	}
	return clean + "/"
}

package main

import (
	"archive/tar"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	"debug/elf"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type Manifest struct {
	ID                 string   `yaml:"id" json:"id"`
	Name               string   `yaml:"name" json:"name"`
	Version            string   `yaml:"version" json:"version"`
	Description        string   `yaml:"description" json:"description"`
	Runtime            string   `yaml:"runtime" json:"runtime"`
	Arch               string   `yaml:"arch,omitempty" json:"arch,omitempty"`
	Entrypoint         string   `yaml:"entrypoint" json:"entrypoint"`
	Author             string   `yaml:"author,omitempty" json:"author,omitempty"`
	License            string   `yaml:"license,omitempty" json:"license,omitempty"`
	SourceURL          string   `yaml:"source_url,omitempty" json:"source_url,omitempty"`
	MinTinyCronVersion string   `yaml:"min_tinycron_version,omitempty" json:"min_tinycron_version,omitempty"`
	Tags               []string `yaml:"tags,omitempty" json:"tags,omitempty"`
}

type Index struct {
	SchemaVersion int           `json:"schema_version"`
	GeneratedAt   string        `json:"generated_at"`
	Plugins       []PluginEntry `json:"plugins"`
}

type PluginEntry struct {
	ID                 string              `json:"id"`
	Name               string              `json:"name"`
	Version            string              `json:"version"`
	Description        string              `json:"description"`
	Author             string              `json:"author,omitempty"`
	License            string              `json:"license,omitempty"`
	SourceURL          string              `json:"source_url,omitempty"`
	Runtime            string              `json:"runtime"`
	MinTinyCronVersion string              `json:"min_tinycron_version,omitempty"`
	Privilege          string              `json:"privilege"`
	Tags               []string            `json:"tags,omitempty"`
	Artifacts          map[string]Artifact `json:"artifacts"`
}

type Artifact struct {
	URL       string `json:"url"`
	PkgSHA256 string `json:"pkg_sha256"`
	BinSHA256 string `json:"bin_sha256,omitempty"`
	SizeBytes int64  `json:"size_bytes"`
}

func main() {
	pluginsDir := flag.String("plugins", "../../plugins", "插件源码根目录")
	outDir := flag.String("out", "../../dist", "构建输出目录")
	baseURL := flag.String("base-url", "https://github.com/xinjay/tinycron-plugins/releases/latest/download", "构件下载基础 URL")
	flag.Parse()

	if err := run(*pluginsDir, *outDir, strings.TrimRight(*baseURL, "/")); err != nil {
		fmt.Fprintf(os.Stderr, "build-registry error: %v\n", err)
		os.Exit(1)
	}
}

func run(pluginsDir, outDir, baseURL string) error {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}

	entries, err := os.ReadDir(pluginsDir)
	if err != nil {
		return err
	}

	var dirs []string
	for _, e := range entries {
		if e.IsDir() {
			dirs = append(dirs, e.Name())
		}
	}
	sort.Strings(dirs)

	targetArches := []string{"linux/amd64", "linux/arm64"}
	idx := Index{
		SchemaVersion: 1,
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
		Plugins:       make([]PluginEntry, 0, len(dirs)),
	}

	for _, name := range dirs {
		pDir := filepath.Join(pluginsDir, name)
		rawManifest, err := os.ReadFile(filepath.Join(pDir, "manifest.yaml"))
		if err != nil {
			return fmt.Errorf("%s: 读取 manifest.yaml 失败: %w", name, err)
		}
		var m Manifest
		if err := yaml.Unmarshal(rawManifest, &m); err != nil {
			return fmt.Errorf("%s: 解析 manifest.yaml 失败: %w", name, err)
		}
		if m.ID != name {
			return fmt.Errorf("%s: manifest id (%s) 必须与目录名一致", name, m.ID)
		}
		if m.Runtime != "binary" {
			return fmt.Errorf("%s: 官方公共仓仅接受纯静态 Go binary 插件（当前 runtime=%s）", name, m.Runtime)
		}

		pe := PluginEntry{
			ID:                 m.ID,
			Name:               m.Name,
			Version:            m.Version,
			Description:        m.Description,
			Author:             m.Author,
			License:            m.License,
			SourceURL:          m.SourceURL,
			Runtime:            m.Runtime,
			MinTinyCronVersion: m.MinTinyCronVersion,
			Privilege:          "standard", // 3A 零特权硬编码标识
			Tags:               m.Tags,
			Artifacts:          make(map[string]Artifact, len(targetArches)),
		}

		for _, arch := range targetArches {
			goArch := strings.TrimPrefix(arch, "linux/")
			pkgName := fmt.Sprintf("%s-%s-linux-%s.tar.gz", m.ID, m.Version, goArch)
			pkgOut := filepath.Join(outDir, pkgName)

			binSHA, pkgSHA, pkgSize, err := buildAndPack(pDir, rawManifest, m.Entrypoint, arch, goArch, pkgOut)
			if err != nil {
				return fmt.Errorf("%s (%s): %w", name, arch, err)
			}
			pe.Artifacts[arch] = Artifact{
				URL:       baseURL + "/" + pkgName,
				PkgSHA256: pkgSHA,
				BinSHA256: binSHA,
				SizeBytes: pkgSize,
			}
			fmt.Printf("Built %-20s %-12s pkg=%s (%d bytes)\n", m.ID, arch, pkgName, pkgSize)
		}
		idx.Plugins = append(idx.Plugins, pe)
	}

	rawIdx, err := json.MarshalIndent(idx, "", "  ")
	if err != nil {
		return err
	}
	rawIdx = append(rawIdx, '\n')
	idxPath := filepath.Join(outDir, "index.json")
	if err := os.WriteFile(idxPath, rawIdx, 0o644); err != nil {
		return err
	}

	privHex := strings.TrimSpace(os.Getenv("REGISTRY_SIGNING_KEY"))
	if privHex == "" {
		fmt.Println("提示: 未设置 REGISTRY_SIGNING_KEY，已跳过生成 index.json.sig（仅可用于本地干跑）")
		return nil
	}
	privBytes, err := hex.DecodeString(privHex)
	if err != nil || len(privBytes) != ed25519.PrivateKeySize {
		return fmt.Errorf("REGISTRY_SIGNING_KEY 格式非法（须为 128 位 Hex Ed25519 私钥）")
	}
	sig := ed25519.Sign(ed25519.PrivateKey(privBytes), rawIdx)
	sigPath := filepath.Join(outDir, "index.json.sig")
	if err := os.WriteFile(sigPath, []byte(base64.StdEncoding.EncodeToString(sig)+"\n"), 0o644); err != nil {
		return err
	}
	fmt.Printf("Signed %s -> %s\n", idxPath, sigPath)
	return nil
}

func buildAndPack(srcDir string, rawManifest []byte, entrypoint, arch, goArch, outPath string) (binSHA, pkgSHA string, sizeBytes int64, err error) {
	stageDir, err := os.MkdirTemp("", "tc-reg-stage-*")
	if err != nil {
		return "", "", 0, err
	}
	defer os.RemoveAll(stageDir)

	var doc map[string]any
	if err := yaml.Unmarshal(rawManifest, &doc); err != nil {
		return "", "", 0, err
	}
	doc["arch"] = arch
	stagedManifest, err := yaml.Marshal(doc)
	if err != nil {
		return "", "", 0, err
	}
	manifestPath := filepath.Join(stageDir, "manifest.yaml")
	if err := os.WriteFile(manifestPath, stagedManifest, 0o644); err != nil {
		return "", "", 0, err
	}

	binPath := filepath.Join(stageDir, filepath.FromSlash(entrypoint))
	if err := os.MkdirAll(filepath.Dir(binPath), 0o755); err != nil {
		return "", "", 0, err
	}

	cmd := exec.Command("go", "build", "-trimpath", "-ldflags=-s -w", "-o", binPath, ".")
	cmd.Dir = srcDir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+goArch)
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", "", 0, fmt.Errorf("go build 失败: %w\n%s", err, string(out))
	}

	binSHA, err = validateStaticELF(binPath, goArch)
	if err != nil {
		return "", "", 0, err
	}

	if err := writeTarGz(outPath, []struct {
		name string
		path string
		mode int64
	}{
		{name: "manifest.yaml", path: manifestPath, mode: 0o644},
		{name: entrypoint, path: binPath, mode: 0o755},
	}); err != nil {
		return "", "", 0, err
	}

	pkgSHA, sizeBytes, err = fileSHA256(outPath)
	return binSHA, pkgSHA, sizeBytes, err
}

func validateStaticELF(binPath, goArch string) (string, error) {
	ef, err := elf.Open(binPath)
	if err != nil {
		return "", err
	}
	defer ef.Close()
	if ef.Class != elf.ELFCLASS64 {
		return "", fmt.Errorf("非 64 位 ELF: %s", ef.Class)
	}
	switch goArch {
	case "amd64":
		if ef.Machine != elf.EM_X86_64 {
			return "", fmt.Errorf("非 amd64 ELF: %s", ef.Machine)
		}
	case "arm64":
		if ef.Machine != elf.EM_AARCH64 {
			return "", fmt.Errorf("非 arm64 ELF: %s", ef.Machine)
		}
	}
	for _, p := range ef.Progs {
		if p.Type == elf.PT_INTERP {
			return "", fmt.Errorf("检测到动态链接器依赖 PT_INTERP")
		}
	}
	sha, _, err := fileSHA256(binPath)
	return sha, err
}

func writeTarGz(outPath string, items []struct {
	name string
	path string
	mode int64
}) error {
	f, err := os.Create(outPath)
	if err != nil {
		return err
	}
	gw := gzip.NewWriter(f)
	tw := tar.NewWriter(gw)
	for _, item := range items {
		info, err := os.Stat(item.path)
		if err != nil {
			_ = f.Close()
			return err
		}
		if err := tw.WriteHeader(&tar.Header{
			Name: item.name,
			Mode: item.mode,
			Size: info.Size(),
		}); err != nil {
			_ = f.Close()
			return err
		}
		src, err := os.Open(item.path)
		if err != nil {
			_ = f.Close()
			return err
		}
		_, copyErr := io.Copy(tw, src)
		_ = src.Close()
		if copyErr != nil {
			_ = f.Close()
			return copyErr
		}
	}
	if err := tw.Close(); err != nil {
		_ = f.Close()
		return err
	}
	if err := gw.Close(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func fileSHA256(p string) (string, int64, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

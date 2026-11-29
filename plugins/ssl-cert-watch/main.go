package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"math"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/xinjay/TinyCron/sdk"
)

const maxConcurrentChecks = 4

type targetResult struct {
	addr       string
	subject    string
	notAfter   string
	remainDays int
	warning    string
}

func main() {
	sdk.Run(func(ctx context.Context, in *sdk.Input, log *sdk.Logger) error {
		return runCheck(ctx, in, log, nil)
	})
}

func runCheck(ctx context.Context, in *sdk.Input, log *sdk.Logger, tlsCfgOverride *tls.Config) error {
	targets := parseTargets(in.GetString("targets", ""))
	if len(targets) == 0 {
		return fmt.Errorf("未提供任何检测目标 targets")
	}
	warnDays := in.GetInt("warn_days", 14)
	if warnDays < 0 {
		warnDays = 14
	}
	timeoutSec := in.GetInt("timeout_sec", 8)
	if timeoutSec <= 0 {
		timeoutSec = 8
	}
	verifyChain := in.GetBool("verify_chain", true)

	results := make([]targetResult, len(targets))
	sem := make(chan struct{}, maxConcurrentChecks)
	var wg sync.WaitGroup

	for i, addr := range targets {
		wg.Add(1)
		go func(idx int, target string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				results[idx] = targetResult{addr: target, warning: fmt.Sprintf("%s: 已取消 (%v)", target, ctx.Err())}
				return
			}
			results[idx] = probeTarget(ctx, target, timeoutSec, warnDays, verifyChain, tlsCfgOverride)
		}(i, addr)
	}
	wg.Wait()

	if ctx.Err() != nil {
		return ctx.Err()
	}

	minDaysFound := -1
	var warnings []string
	for _, r := range results {
		if r.notAfter != "" {
			log.Info("证书状态",
				sdk.F("target", r.addr),
				sdk.F("subject", r.subject),
				sdk.F("not_after", r.notAfter),
				sdk.F("remain_days", r.remainDays),
			)
			if minDaysFound == -1 || r.remainDays < minDaysFound {
				minDaysFound = r.remainDays
			}
		} else if r.warning != "" {
			log.Error("证书探测失败", sdk.F("target", r.addr), sdk.F("detail", r.warning))
		}
		if r.warning != "" {
			warnings = append(warnings, r.warning)
		}
	}

	if len(warnings) > 0 {
		msg := fmt.Sprintf("巡检告警: %s", strings.Join(warnings, "; "))
		log.Summary(msg)
		return fmt.Errorf("%s", msg)
	}

	log.Summary(fmt.Sprintf("已巡检 %d 个域名，最短证书剩余 %d 天", len(targets), minDaysFound))
	return nil
}

func probeTarget(ctx context.Context, addr string, timeoutSec, warnDays int, verifyChain bool, tlsCfgOverride *tls.Config) targetResult {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}

	cfg := &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: !verifyChain,
	}
	if tlsCfgOverride != nil {
		cfg = tlsCfgOverride.Clone()
		if cfg.ServerName == "" {
			cfg.ServerName = host
		}
	}

	dialer := &net.Dialer{Timeout: time.Duration(timeoutSec) * time.Second}
	connCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
	defer cancel()

	rawConn, err := dialer.DialContext(connCtx, "tcp", addr)
	if err != nil {
		return targetResult{addr: addr, warning: fmt.Sprintf("%s: 连接失败 (%v)", addr, err)}
	}

	tlsConn := tls.Client(rawConn, cfg)
	if err := tlsConn.HandshakeContext(connCtx); err != nil {
		_ = tlsConn.Close()
		return targetResult{addr: addr, warning: fmt.Sprintf("%s: 握手失败 (%v)", addr, err)}
	}

	certs := tlsConn.ConnectionState().PeerCertificates
	_ = tlsConn.Close()
	if len(certs) == 0 {
		return targetResult{addr: addr, warning: fmt.Sprintf("%s: 服务端未返回证书", addr)}
	}

	leaf := certs[0]
	remainDays := int(math.Floor(time.Until(leaf.NotAfter).Hours() / 24))
	res := targetResult{
		addr:       addr,
		subject:    leaf.Subject.CommonName,
		notAfter:   leaf.NotAfter.UTC().Format(time.RFC3339),
		remainDays: remainDays,
	}
	if remainDays < warnDays {
		res.warning = fmt.Sprintf("%s 仅剩 %d 天（阈值 %d 天）", addr, remainDays, warnDays)
	}
	return res
}

func parseTargets(raw string) []string {
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '\n' || r == '\r' || r == ' ' || r == '\t'
	})
	var out []string
	for _, f := range fields {
		s := strings.TrimSpace(f)
		s = strings.TrimPrefix(s, "https://")
		s = strings.TrimPrefix(s, "http://")
		s = strings.TrimSuffix(s, "/")
		if s == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(s); err != nil {
			s = net.JoinHostPort(s, "443")
		}
		out = append(out, s)
	}
	return out
}

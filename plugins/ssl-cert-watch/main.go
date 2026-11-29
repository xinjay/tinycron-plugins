package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/xinjay/TinyCron/sdk"
)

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
	if warnDays <= 0 {
		warnDays = 14
	}
	timeoutSec := in.GetInt("timeout_sec", 8)
	if timeoutSec <= 0 {
		timeoutSec = 8
	}
	verifyChain := in.GetBool("verify_chain", true)

	minRemain := warnDays * 24 * 365 // placeholder replaced cleanly below
	_ = minRemain
	minDaysFound := -1
	var warnings []string

	for _, addr := range targets {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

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
		rawConn, err := dialer.DialContext(connCtx, "tcp", addr)
		if err != nil {
			cancel()
			log.Error("TLS 连接失败", sdk.F("target", addr), sdk.F("error", err.Error()))
			warnings = append(warnings, fmt.Sprintf("%s: 连接失败 (%v)", addr, err))
			continue
		}

		tlsConn := tls.Client(rawConn, cfg)
		err = tlsConn.HandshakeContext(connCtx)
		cancel()
		if err != nil {
			_ = tlsConn.Close()
			log.Error("TLS 握手或证书校验失败", sdk.F("target", addr), sdk.F("error", err.Error()))
			warnings = append(warnings, fmt.Sprintf("%s: 握手失败 (%v)", addr, err))
			continue
		}

		certs := tlsConn.ConnectionState().PeerCertificates
		_ = tlsConn.Close()
		if len(certs) == 0 {
			warnings = append(warnings, fmt.Sprintf("%s: 服务端未返回证书", addr))
			continue
		}

		leaf := certs[0]
		remainDays := int(time.Until(leaf.NotAfter).Hours() / 24)
		if minDaysFound == -1 || remainDays < minDaysFound {
			minDaysFound = remainDays
		}

		log.Info("证书状态",
			sdk.F("target", addr),
			sdk.F("subject", leaf.Subject.CommonName),
			sdk.F("not_after", leaf.NotAfter.UTC().Format(time.RFC3339)),
			sdk.F("remain_days", remainDays),
		)

		if remainDays < warnDays {
			warnings = append(warnings, fmt.Sprintf("%s 仅剩 %d 天（阈值 %d 天）", addr, remainDays, warnDays))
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

package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"
)

type s3Client struct {
	endpoint     string
	region       string
	bucket       string
	usePathStyle bool
	accessKey    string
	secretKey    string
	httpClient   *http.Client
}

type s3Object struct {
	Key          string
	LastModified time.Time
}

func (c *s3Client) buildURL(objectKey string, query url.Values) (string, string, error) {
	u, err := url.Parse(strings.TrimRight(c.endpoint, "/"))
	if err != nil {
		return "", "", err
	}
	cleanKey := strings.TrimLeft(objectKey, "/")
	if c.usePathStyle {
		p := "/" + url.PathEscape(c.bucket)
		if cleanKey != "" {
			p += "/" + escapePathSegments(cleanKey)
		}
		u.Path = p
		u.RawPath = p
	} else {
		u.Host = c.bucket + "." + u.Host
		p := "/"
		if cleanKey != "" {
			p += escapePathSegments(cleanKey)
		}
		u.Path = p
		u.RawPath = p
	}
	if len(query) > 0 {
		u.RawQuery = encodeQuerySigV4(query)
	}
	return u.String(), u.Host, nil
}

func (c *s3Client) signAndDo(ctx context.Context, method, objectKey string, query url.Values, body io.Reader, contentLen int64, payloadSHA256, contentType string) (*http.Response, error) {
	fullURL, hostHeader, err := c.buildURL(objectKey, query)
	if err != nil {
		return nil, err
	}
	if payloadSHA256 == "" {
		payloadSHA256 = sha256HexBytes(nil)
	}
	req, err := http.NewRequestWithContext(ctx, method, fullURL, body)
	if err != nil {
		return nil, err
	}
	if contentLen >= 0 {
		req.ContentLength = contentLen
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}

	now := time.Now().UTC()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")

	req.Host = hostHeader
	req.Header.Set("x-amz-date", amzDate)
	req.Header.Set("x-amz-content-sha256", payloadSHA256)

	parsedURL, _ := url.Parse(fullURL)
	canonicalURI := parsedURL.EscapedPath()
	if canonicalURI == "" {
		canonicalURI = "/"
	}
	canonicalQuery := parsedURL.RawQuery

	signedHeadersMap := map[string]string{
		"host":                 strings.ToLower(hostHeader),
		"x-amz-content-sha256": payloadSHA256,
		"x-amz-date":           amzDate,
	}
	if contentType != "" {
		signedHeadersMap["content-type"] = contentType
	}
	headerKeys := make([]string, 0, len(signedHeadersMap))
	for k := range signedHeadersMap {
		headerKeys = append(headerKeys, k)
	}
	sort.Strings(headerKeys)

	var canonHeaders strings.Builder
	for _, k := range headerKeys {
		canonHeaders.WriteString(k)
		canonHeaders.WriteByte(':')
		canonHeaders.WriteString(strings.TrimSpace(signedHeadersMap[k]))
		canonHeaders.WriteByte('\n')
	}
	signedHeadersStr := strings.Join(headerKeys, ";")

	canonicalRequest := strings.Join([]string{
		method,
		canonicalURI,
		canonicalQuery,
		canonHeaders.String(),
		signedHeadersStr,
		payloadSHA256,
	}, "\n")

	credentialScope := fmt.Sprintf("%s/%s/s3/aws4_request", dateStamp, c.region)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		credentialScope,
		sha256HexBytes([]byte(canonicalRequest)),
	}, "\n")

	signingKey := deriveSigV4Key(c.secretKey, dateStamp, c.region, "s3")
	signature := hex.EncodeToString(hmacSHA256(signingKey, []byte(stringToSign)))

	authHeader := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		c.accessKey, credentialScope, signedHeadersStr, signature)
	req.Header.Set("Authorization", authHeader)

	return c.httpClient.Do(req)
}

func (c *s3Client) PutFile(ctx context.Context, objectKey, filePath, contentType string) (int64, string, error) {
	payloadSHA, sizeBytes, err := fileSHA256AndSize(filePath)
	if err != nil {
		return 0, "", err
	}
	f, err := os.Open(filePath)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()

	resp, err := c.signAndDo(ctx, http.MethodPut, objectKey, nil, f, sizeBytes, payloadSHA, contentType)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return 0, "", fmt.Errorf("PutObject 失败 (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return sizeBytes, payloadSHA, nil
}

func (c *s3Client) ListObjectsV2(ctx context.Context, prefix string) ([]s3Object, error) {
	var all []s3Object
	token := ""
	for {
		q := url.Values{}
		q.Set("list-type", "2")
		if prefix != "" {
			q.Set("prefix", prefix)
		}
		if token != "" {
			q.Set("continuation-token", token)
		}
		resp, err := c.signAndDo(ctx, http.MethodGet, "", q, nil, 0, "", "")
		if err != nil {
			return nil, err
		}
		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
		_ = resp.Body.Close()
		if readErr != nil {
			return nil, readErr
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, fmt.Errorf("ListObjectsV2 失败 (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
		}
		var res struct {
			IsTruncated           bool   `xml:"IsTruncated"`
			NextContinuationToken string `xml:"NextContinuationToken"`
			Contents              []struct {
				Key          string `xml:"Key"`
				LastModified string `xml:"LastModified"`
			} `xml:"Contents"`
		}
		if err := xml.Unmarshal(raw, &res); err != nil {
			return nil, fmt.Errorf("解析 ListObjectsV2 XML 失败: %w", err)
		}
		for _, item := range res.Contents {
			lm, _ := time.Parse(time.RFC3339Nano, item.LastModified)
			all = append(all, s3Object{Key: item.Key, LastModified: lm})
		}
		if !res.IsTruncated || res.NextContinuationToken == "" {
			break
		}
		token = res.NextContinuationToken
	}
	return all, nil
}

func (c *s3Client) DeleteObject(ctx context.Context, objectKey string) error {
	resp, err := c.signAndDo(ctx, http.MethodDelete, objectKey, nil, nil, 0, "", "")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("DeleteObject 失败 (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil
}

func deriveSigV4Key(secret, dateStamp, region, service string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secret), []byte(dateStamp))
	kRegion := hmacSHA256(kDate, []byte(region))
	kService := hmacSHA256(kRegion, []byte(service))
	return hmacSHA256(kService, []byte("aws4_request"))
}

func hmacSHA256(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}

func sha256HexBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func fileSHA256AndSize(path string) (string, int64, error) {
	f, err := os.Open(path)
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

func escapePathSegments(p string) string {
	segs := strings.Split(p, "/")
	for i, s := range segs {
		segs[i] = awsURIEscape(s)
	}
	return strings.Join(segs, "/")
}

func encodeQuerySigV4(q url.Values) string {
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		vals := append([]string(nil), q[k]...)
		sort.Strings(vals)
		ek := awsURIEscape(k)
		for _, v := range vals {
			parts = append(parts, ek+"="+awsURIEscape(v))
		}
	}
	return strings.Join(parts, "&")
}

func awsURIEscape(s string) string {
	escaped := url.QueryEscape(s)
	return strings.ReplaceAll(escaped, "+", "%20")
}

package backup

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"
)

// S3Config defines connection parameters for an S3-compatible object store (AWS S3, MinIO, R2, OSS).
type S3Config struct {
	Endpoint        string
	Region          string
	Bucket          string
	Prefix          string
	AccessKeyID     string
	SecretAccessKey string
	PathStyle       bool
	HTTPClient      *http.Client
}

// PutObject uploads payload to key using pure-Go AWS Signature Version 4 (AWS4-HMAC-SHA256).
func (c S3Config) PutObject(ctx context.Context, objectName string, payload []byte, now time.Time) (string, error) {
	if strings.TrimSpace(c.Endpoint) == "" || strings.TrimSpace(c.Bucket) == "" ||
		strings.TrimSpace(c.AccessKeyID) == "" || strings.TrimSpace(c.SecretAccessKey) == "" {
		return "", errors.New("S3 目标配置不完整（需填写 Endpoint、Bucket、AccessKey 与 SecretKey）")
	}
	u, err := url.Parse(strings.TrimSpace(c.Endpoint))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return "", fmt.Errorf("无效的 S3 Endpoint %q", c.Endpoint)
	}
	region := strings.TrimSpace(c.Region)
	if region == "" {
		region = "us-east-1"
	}
	key := strings.TrimLeft(path.Join(strings.Trim(c.Prefix, "/"), strings.TrimLeft(objectName, "/")), "/")

	var targetURL string
	var canonicalURI string
	var hostHeader string
	if c.PathStyle {
		canonicalURI = "/" + urlEncodePath(c.Bucket) + "/" + urlEncodePath(key)
		hostHeader = u.Host
		targetURL = u.Scheme + "://" + u.Host + canonicalURI
	} else {
		canonicalURI = "/" + urlEncodePath(key)
		hostHeader = c.Bucket + "." + u.Host
		targetURL = u.Scheme + "://" + hostHeader + canonicalURI
	}

	ts := now.UTC()
	amzDate := ts.Format("20060102T150405Z")
	dateStamp := ts.Format("20060102")
	payloadHash := sha256HexBytes(payload)

	req, err := http.NewRequestWithContext(ctx, http.MethodPut, targetURL, bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	req.Host = hostHeader
	req.ContentLength = int64(len(payload))
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	req.Header.Set("X-Amz-Date", amzDate)

	signedHeaders := "host;x-amz-content-sha256;x-amz-date"
	canonicalHeaders := fmt.Sprintf("host:%s\nx-amz-content-sha256:%s\nx-amz-date:%s\n", hostHeader, payloadHash, amzDate)
	canonicalRequest := strings.Join([]string{
		http.MethodPut,
		canonicalURI,
		"",
		canonicalHeaders,
		signedHeaders,
		payloadHash,
	}, "\n")

	scope := fmt.Sprintf("%s/%s/s3/aws4_request", dateStamp, region)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		sha256HexBytes([]byte(canonicalRequest)),
	}, "\n")

	sigKey := deriveSigV4Key(c.SecretAccessKey, dateStamp, region, "s3")
	signature := hex.EncodeToString(hmacSHA256(sigKey, []byte(stringToSign)))
	req.Header.Set("Authorization", fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		c.AccessKeyID, scope, signedHeaders, signature))

	cli := c.HTTPClient
	if cli == nil {
		cli = &http.Client{
			Timeout: 30 * time.Second,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	resp, err := cli.Do(req)
	if err != nil {
		return "", fmt.Errorf("上传 S3 备份失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return "", fmt.Errorf("S3 返回 HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return fmt.Sprintf("s3://%s/%s", c.Bucket, key), nil
}

func deriveSigV4Key(secret, dateStamp, region, service string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secret), []byte(dateStamp))
	kRegion := hmacSHA256(kDate, []byte(region))
	kService := hmacSHA256(kRegion, []byte(service))
	return hmacSHA256(kService, []byte("aws4_request"))
}

func hmacSHA256(key, msg []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(msg)
	return m.Sum(nil)
}

func sha256HexBytes(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func urlEncodePath(p string) string {
	parts := strings.Split(p, "/")
	for i, seg := range parts {
		parts[i] = url.PathEscape(seg)
	}
	return strings.Join(parts, "/")
}

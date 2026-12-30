package attacksurface

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

const (
	basicTimeFormat = "20060102T150405Z"
	unsignedPayload = "UNSIGNED-PAYLOAD"
)

func hmacSHA256(key []byte, text string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(text))
	return mac.Sum(nil)
}

func hexSHA256(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

// rfc3986 escapes everything except unreserved characters.
func rfc3986(text string) string {
	return strings.NewReplacer("+", "%20", "*", "%2A", "%7E", "~").Replace(url.QueryEscape(text))
}

func canonicalQuery(values url.Values) string {
	pairs := []string{}
	for key, list := range values {
		for _, v := range list {
			pairs = append(pairs, rfc3986(key)+"="+rfc3986(v))
		}
	}
	sort.Strings(pairs)
	return strings.Join(pairs, "&")
}

func canonicalHeaders(req *http.Request, names []string) string {
	sort.Strings(names)
	var b strings.Builder
	for _, name := range names {
		value := req.Header.Get(name)
		if name == "host" {
			value = req.URL.Host
		}
		b.WriteString(name + ":" + strings.TrimSpace(value) + "\n")
	}
	return b.String()
}

func escapedPath(u *url.URL) string {
	if u.EscapedPath() == "" {
		return "/"
	}
	return u.EscapedPath()
}

// signAliyunRPC implements the RPC signature (HMAC-SHA1, version 1.0).
func signAliyunRPC(method string, params url.Values, secret string) string {
	text := method + "&%2F&" + rfc3986(canonicalQuery(params))
	mac := hmac.New(sha1.New, []byte(secret+"&"))
	mac.Write([]byte(text))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// signOSS implements the OSS V4 header signature. resource is /bucket/ or /.
func signOSS(req *http.Request, account CloudAccount, region, resource string, now time.Time) {
	stamp := now.UTC().Format(basicTimeFormat)
	req.Header.Set("x-oss-date", stamp)
	req.Header.Set("x-oss-content-sha256", unsignedPayload)
	names := []string{"x-oss-date", "x-oss-content-sha256"}
	if account.SessionToken != "" {
		req.Header.Set("x-oss-security-token", account.SessionToken)
		names = append(names, "x-oss-security-token")
	}
	// OSS writes valueless parameters without "=".
	query := []string{}
	for key, list := range req.URL.Query() {
		item := rfc3986(key)
		if len(list) > 0 && list[0] != "" {
			item += "=" + rfc3986(list[0])
		}
		query = append(query, item)
	}
	sort.Strings(query)
	canonical := strings.Join([]string{req.Method, resource, strings.Join(query, "&"), canonicalHeaders(req, names), "", unsignedPayload}, "\n")
	scope := stamp[:8] + "/" + region + "/oss/aliyun_v4_request"
	text := "OSS4-HMAC-SHA256\n" + stamp + "\n" + scope + "\n" + hexSHA256(canonical)
	key := hmacSHA256([]byte("aliyun_v4"+account.AccessKeySecret), stamp[:8])
	for _, part := range []string{region, "oss", "aliyun_v4_request"} {
		key = hmacSHA256(key, part)
	}
	req.Header.Set("Authorization", "OSS4-HMAC-SHA256 Credential="+account.AccessKeyID+"/"+scope+",Signature="+hex.EncodeToString(hmacSHA256(key, text)))
}

// signAWS implements Signature Version 4 for body-less requests.
func signAWS(req *http.Request, account CloudAccount, region, service string, now time.Time) {
	stamp := now.UTC().Format(basicTimeFormat)
	req.Header.Set("x-amz-date", stamp)
	names := []string{"host", "x-amz-date"}
	payload := hexSHA256("")
	if service == "s3" {
		req.Header.Set("x-amz-content-sha256", payload)
		names = append(names, "x-amz-content-sha256")
	}
	if req.Header.Get("Content-Type") != "" {
		names = append(names, "content-type")
	}
	if account.SessionToken != "" {
		req.Header.Set("x-amz-security-token", account.SessionToken)
		names = append(names, "x-amz-security-token")
	}
	headers := canonicalHeaders(req, names)
	signed := strings.Join(names, ";")
	query := canonicalQuery(req.URL.Query())
	req.URL.RawQuery = query
	canonical := strings.Join([]string{req.Method, escapedPath(req.URL), query, headers, signed, payload}, "\n")
	scope := stamp[:8] + "/" + region + "/" + service + "/aws4_request"
	text := "AWS4-HMAC-SHA256\n" + stamp + "\n" + scope + "\n" + hexSHA256(canonical)
	key := hmacSHA256([]byte("AWS4"+account.AccessKeySecret), stamp[:8])
	for _, part := range []string{region, service, "aws4_request"} {
		key = hmacSHA256(key, part)
	}
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+account.AccessKeyID+"/"+scope+", SignedHeaders="+signed+", Signature="+hex.EncodeToString(hmacSHA256(key, text)))
}

// signHuawei implements the API gateway signature (SDK-HMAC-SHA256).
func signHuawei(req *http.Request, account CloudAccount, now time.Time) {
	stamp := now.UTC().Format(basicTimeFormat)
	req.Header.Set("x-sdk-date", stamp)
	names := []string{"host", "x-sdk-date"}
	if account.SessionToken != "" {
		req.Header.Set("x-security-token", account.SessionToken)
		names = append(names, "x-security-token")
	}
	headers := canonicalHeaders(req, names)
	signed := strings.Join(names, ";")
	query := canonicalQuery(req.URL.Query())
	req.URL.RawQuery = query
	path := escapedPath(req.URL)
	if !strings.HasSuffix(path, "/") {
		path += "/"
	}
	canonical := strings.Join([]string{req.Method, path, query, headers, signed, hexSHA256("")}, "\n")
	text := "SDK-HMAC-SHA256\n" + stamp + "\n" + hexSHA256(canonical)
	req.Header.Set("Authorization", "SDK-HMAC-SHA256 Access="+account.AccessKeyID+", SignedHeaders="+signed+", Signature="+hex.EncodeToString(hmacSHA256([]byte(account.AccessKeySecret), text)))
}

// signUCloud hashes the sorted parameters followed by the private key.
func signUCloud(params url.Values, privateKey string) string {
	keys := make([]string, 0, len(params))
	for key := range params {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, key := range keys {
		b.WriteString(key + params.Get(key))
	}
	b.WriteString(privateKey)
	sum := sha1.Sum([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

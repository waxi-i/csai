package attacksurface

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"csai/internal/database"
)

const (
	cloudResponseLimit = 32 << 20
	cloudMaxPages      = 500
	cloudConcurrency   = 6
)

// Inventory is the read-only snapshot of one account.
type Inventory struct {
	Resources []database.SurfaceResource
	Edges     []database.SurfaceEdge
	Findings  []database.Exposure
	Completed []string // sync scopes that were read to the end
	Warnings  []string
}

type collector func(ctx context.Context, c *cloudClient) error

var collectors map[string]collector

func init() {
	collectors = map[string]collector{
		ProviderAliyun: collectAliyun,
		ProviderHuawei: collectHuawei,
		ProviderAWS:    collectAWS,
		ProviderUCloud: collectUCloud,
	}
}

type cloudClient struct {
	account CloudAccount
	http    *http.Client
	now     func() time.Time
	backoff time.Duration

	mu  sync.Mutex
	inv Inventory
}

func newCloudClient(account CloudAccount, transport http.RoundTripper) *cloudClient {
	return &cloudClient{
		account: account,
		http: &http.Client{
			Transport: transport,
			Timeout:   30 * time.Second,
			// Requests are signed for one host; a redirect must not carry them elsewhere.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		now:     time.Now,
		backoff: time.Second,
	}
}

// SyncAccount never returns a partial failure as an error: failed scopes are
// listed as warnings and left out of Completed.
func SyncAccount(ctx context.Context, account CloudAccount, transport http.RoundTripper) (*Inventory, error) {
	return newCloudClient(account, transport).sync(ctx)
}

func (c *cloudClient) sync(ctx context.Context) (*Inventory, error) {
	collect := collectors[c.account.Provider]
	if collect == nil {
		return nil, fmt.Errorf("不支持的云厂商：%s", c.account.Provider)
	}
	if err := collect(ctx, c); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sort.Strings(c.inv.Completed)
	sort.Strings(c.inv.Warnings)
	return &c.inv, nil
}

// batch collects the output of one region|service scope.
type batch struct {
	c      *cloudClient
	scope  string
	region string
	inv    Inventory
}

func (b *batch) add(r database.SurfaceResource) {
	r.AccountID, r.Provider, r.SyncScope = b.c.account.ID, b.c.account.Provider, b.scope
	if r.Region == "" {
		r.Region = b.region
	}
	r.Key = resourceKey(r.Type, r.ID)
	r.Domain = strings.ToLower(strings.TrimSuffix(r.Domain, "."))
	r.PublicIPs = publicIPs(r.PublicIPs)
	b.inv.Resources = append(b.inv.Resources, r)
}

func (b *batch) link(from, to string) {
	if from != "" && to != "" && from != to {
		b.inv.Edges = append(b.inv.Edges, database.SurfaceEdge{AccountID: b.c.account.ID, SyncScope: b.scope, From: from, To: to})
	}
}

func (b *batch) finding(e database.Exposure) {
	e.AccountID, e.Provider, e.SyncScope, e.Source = b.c.account.ID, b.c.account.Provider, b.scope, database.ExposureSourceCloud
	if e.Region == "" {
		e.Region = b.region
	}
	b.inv.Findings = append(b.inv.Findings, e)
}

func (b *batch) warn(err error) {
	b.inv.Warnings = append(b.inv.Warnings, b.c.warning(b.scope, err))
}

func (c *cloudClient) warning(scope string, err error) string {
	return fmt.Sprintf("%s %s：%s", c.account.Name, scope, describeCloudError(err))
}

// scope runs one region|service read. Its rows are kept even when it fails half
// way, but only a full read may later remove or resolve anything.
func (c *cloudClient) scope(ctx context.Context, region, service string, read func(b *batch) error) {
	b := &batch{c: c, scope: region + "|" + service, region: region}
	err := read(b)
	if err != nil && isUnavailableService(err) {
		err = nil
	}
	if err == nil {
		err = ctx.Err()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.inv.Resources = append(c.inv.Resources, b.inv.Resources...)
	c.inv.Edges = append(c.inv.Edges, b.inv.Edges...)
	c.inv.Findings = append(c.inv.Findings, b.inv.Findings...)
	c.inv.Warnings = append(c.inv.Warnings, b.inv.Warnings...)
	if err != nil {
		c.inv.Warnings = append(c.inv.Warnings, c.warning(b.scope, err))
		return
	}
	// A warning inside the scope means some detail is missing.
	if len(b.inv.Warnings) == 0 {
		c.inv.Completed = append(c.inv.Completed, b.scope)
	}
}

// parallel runs jobs with the per-account concurrency limit.
func parallel(jobs []func()) {
	sem := make(chan struct{}, cloudConcurrency)
	var wg sync.WaitGroup
	for _, job := range jobs {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			job()
		}()
	}
	wg.Wait()
}

type cloudError struct {
	Status  int
	Code    string
	Message string
}

func (e *cloudError) Error() string {
	return strings.TrimSpace(fmt.Sprintf("HTTP %d %s %s", e.Status, e.Code, e.Message))
}

// isUnavailableService is true when a region simply does not offer a product.
func isUnavailableService(err error) bool {
	var dns *net.DNSError
	if errors.As(err, &dns) {
		return dns.IsNotFound
	}
	var ce *cloudError
	return errors.As(err, &ce) && (ce.Code == "InvalidRegionId.NotFound" || ce.Code == "OperationDenied.NotSupportRegion")
}

func describeCloudError(err error) string {
	var ce *cloudError
	if errors.As(err, &ce) {
		text := strings.ToLower(ce.Code + " " + ce.Message)
		for _, hint := range []string{"forbidden", "unauthorizedoperation", "accessdenied", "access denied", "notauthorized", "no permission", "not authorized"} {
			if strings.Contains(text, hint) {
				return "只读权限不足（" + firstNonEmpty(ce.Code, fmt.Sprint(ce.Status)) + "）"
			}
		}
		for _, hint := range []string{"invalidaccesskeyid", "invalidclienttokenid", "authfailure", "signaturedoesnotmatch", "incorrect iam authentication", "verifyac"} {
			if strings.Contains(text, hint) {
				return "云密钥无效或签名未通过（" + firstNonEmpty(ce.Code, fmt.Sprint(ce.Status)) + "）"
			}
		}
		return truncate(redactKeys(ce.Error()), 200)
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		// url.Error contains the full signed URL.
		return "网络错误：" + truncate(redactKeys(ue.Err.Error()), 160)
	}
	return truncate(redactKeys(err.Error()), 200)
}

var keyLikePattern = regexp.MustCompile(`\b(LTAI|AKIA|ASIA|STS\.)[A-Za-z0-9]{6,}`)

func redactKeys(text string) string { return keyLikePattern.ReplaceAllString(text, "$1***") }

// send signs and sends a request, retrying throttling and transient failures.
// Every call in this package is a read, so repeating one is safe.
func (c *cloudClient) send(ctx context.Context, build func() (*http.Request, error)) ([]byte, http.Header, error) {
	var last error
	for attempt := 0; attempt < 4; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return nil, nil, ctx.Err()
			case <-time.After(c.backoff << (attempt - 1)):
			}
		}
		req, err := build()
		if err != nil {
			return nil, nil, err
		}
		resp, err := c.http.Do(req.WithContext(ctx))
		if err != nil {
			var dns *net.DNSError
			if errors.As(err, &dns) && dns.IsNotFound {
				return nil, nil, err
			}
			last = err
			continue
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, cloudResponseLimit+1))
		_ = resp.Body.Close()
		if err != nil {
			last = err
			continue
		}
		if len(body) > cloudResponseLimit {
			return nil, nil, errors.New("云 API 响应过大")
		}
		if resp.StatusCode/100 == 2 {
			return body, resp.Header, nil
		}
		ce := parseCloudError(resp.StatusCode, body)
		if resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode < 500 && !strings.Contains(ce.Code, "Throttl") && ce.Code != "RequestLimitExceeded" {
			return nil, nil, ce
		}
		last = ce
	}
	return nil, nil, last
}

func parseCloudError(status int, body []byte) *cloudError {
	ce := &cloudError{Status: status}
	var j struct {
		Code      any    `json:"Code"`
		Message   string `json:"Message"`
		ErrorCode string `json:"error_code"`
		ErrorMsg  string `json:"error_msg"`
		Error     struct {
			Message string `json:"message"`
			Code    any    `json:"code"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &j) == nil {
		if j.Code != nil {
			ce.Code = fmt.Sprint(j.Code)
		}
		ce.Code = firstNonEmpty(ce.Code, j.ErrorCode)
		ce.Message = firstNonEmpty(j.Message, j.ErrorMsg, j.Error.Message)
		return ce
	}
	// Covers <Error><Code>, <ErrorResponse><Error><Code> and <Response><Errors><Error><Code>.
	dec := xml.NewDecoder(strings.NewReader(string(body)))
	for {
		tok, err := dec.Token()
		if err != nil {
			return ce
		}
		if start, ok := tok.(xml.StartElement); ok && (start.Name.Local == "Code" || start.Name.Local == "Message") {
			var text string
			if dec.DecodeElement(&text, &start) != nil {
				return ce
			}
			if start.Name.Local == "Code" && ce.Code == "" {
				ce.Code = text
			} else if start.Name.Local == "Message" && ce.Message == "" {
				ce.Message = text
			}
		}
	}
}

// ingressRule is one allow rule. All ports is From 1, To 65535.
type ingressRule struct {
	Group, Protocol string
	From, To        int
	CIDR            string
}

func openToWorld(cidr string) bool {
	prefix, err := netip.ParsePrefix(strings.TrimSpace(cidr))
	return err == nil && prefix.Bits() == 0
}

// ingressFinding summarises world-open sensitive ports of one public resource.
func (b *batch) ingressFinding(resourceType, id, name string, ips []string, rules []ingressRule) {
	ips = publicIPs(ips)
	if len(ips) == 0 {
		return
	}
	ports, groups, all := map[int]bool{}, map[string]bool{}, false
	for _, r := range rules {
		proto := strings.ToLower(r.Protocol)
		if !openToWorld(r.CIDR) || (proto != "tcp" && proto != "all" && proto != "-1" && proto != "") {
			continue
		}
		hit := false
		if r.From <= 1 && r.To >= 65535 {
			all, hit = true, true
		}
		for port := range sensitivePorts {
			if port >= r.From && port <= r.To {
				ports[port], hit = true, true
			}
		}
		if hit {
			groups[r.Group] = true
		}
	}
	if len(ports) == 0 {
		return
	}
	list := make([]int, 0, len(ports))
	for port := range ports {
		list = append(list, port)
	}
	sort.Ints(list)
	names := make([]string, 0, len(groups))
	for g := range groups {
		names = append(names, g)
	}
	sort.Strings(names)
	e := database.Exposure{
		RuleID: "cloud.ingress_open", Category: CategoryCloudConfig, Severity: "medium", Target: ips[0],
		ResourceKey: resourceKey(resourceType, id), ResourceName: name,
		Title:          "安全组对全网放行敏感端口",
		Evidence:       fmt.Sprintf("安全组 %s 对 0.0.0.0/0 放行：%s", strings.Join(names, "、"), describePorts(list)),
		Recommendation: "把来源限制为办公网、VPN 或堡垒机地址；确实需要公网访问的端口单独放行。",
	}
	if all {
		e.Severity, e.Title = "high", "安全组对全网放行所有端口"
		e.Evidence = fmt.Sprintf("安全组 %s 对 0.0.0.0/0 放行全部 TCP 端口", strings.Join(names, "、"))
	}
	b.finding(e)
}

// bucketFinding reports object storage that anyone can read or write.
func (b *batch) bucketFinding(id, name, region, domain string, readable, writable bool, evidence string) {
	if !readable && !writable {
		return
	}
	e := database.Exposure{
		RuleID: "cloud.bucket_public", Category: CategoryCloudConfig, Severity: "medium", Title: "存储桶可公开读取",
		Target: firstNonEmpty(domain, name), Region: region, ResourceKey: resourceKey("bucket", id), ResourceName: name, Evidence: evidence,
		Recommendation: "确认桶内没有敏感数据；如果不是静态资源，请改为私有并开启“阻止公共访问”。",
	}
	if writable {
		e.Severity, e.Title = "critical", "存储桶可公开写入"
	}
	b.finding(e)
}

func (b *batch) databaseFinding(id, name, engine, endpoint string, port int, openWhitelist bool) {
	e := database.Exposure{
		RuleID: "cloud.database_public", Category: CategoryCloudConfig, Severity: "medium", Title: "云数据库开通了公网地址",
		Target: endpoint, Port: port, ResourceKey: resourceKey("rds", id), ResourceName: name,
		Evidence:       fmt.Sprintf("%s 实例存在公网地址 %s", engine, endpoint),
		Recommendation: "释放公网地址，改用内网、VPN 或堡垒机访问。",
	}
	if openWhitelist {
		e.Severity, e.Title = "high", "云数据库对全网开放"
		e.Evidence += "，且白名单允许 0.0.0.0/0"
	}
	b.finding(e)
}

func resourceKey(kind, id string) string {
	if id == "" {
		return ""
	}
	return kind + ":" + id
}

// publicIPs keeps unique, internet-routable IPv4 addresses.
func publicIPs(values []string) []string {
	out, seen := []string{}, map[string]bool{}
	for _, v := range values {
		addr, err := netip.ParseAddr(strings.TrimSpace(v))
		if err != nil || !addr.Is4() || !isPublicAddr(addr) || seen[addr.String()] {
			continue
		}
		seen[addr.String()] = true
		out = append(out, addr.String())
	}
	return out
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func truncate(text string, limit int) string {
	runes := []rune(text)
	if len(runes) <= limit {
		return text
	}
	return string(runes[:limit]) + "…"
}

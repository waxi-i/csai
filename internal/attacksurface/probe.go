package attacksurface

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"csai/internal/database"
)

const (
	probeBodyLimit   = 256 << 10
	certWarnBefore   = 14 * 24 * time.Hour
	perHostParallel  = 16
	probeUserAgent   = "CSAI-AttackSurface/1.0"
	controlAddress   = "192.0.2.1:9" // TEST-NET-1: nothing may ever answer here
	tarpitMinimum    = 20
	danglingRuleID   = "dns.dangling_cname"
	sensitivePortID  = "service.sensitive_port"
	unauthorizedID   = "service.unauthenticated"
	consoleRuleID    = "web.admin_console"
	certExpiredID    = "tls.certificate_expired"
	certExpiringID   = "tls.certificate_expiring"
	certMismatchID   = "tls.certificate_mismatch"
	directoryListing = "web.directory_listing"
)

var errTransparentProxy = errors.New("扫描出口存在透明代理（保留地址也能连通），端口结果不可信，已停止探测")

type portState int

const (
	portFiltered portState = iota
	portClosed
	portOpen
)

type probeTarget struct {
	asset    database.SurfaceAsset
	ports    []int
	expected []int // ports with an open finding, re-checked before they count as closed
	cname    string
}

type probeResult struct {
	target   probeTarget
	state    map[int]portState
	findings []database.Exposure
	checked  map[string]bool // rule|port that got a conclusive answer
	warning  string
}

func ruleKey(rule string, port int) string { return rule + "|" + strconv.Itoa(port) }

type prober struct {
	dial       func(ctx context.Context, network, address string) (net.Conn, error)
	lookup     func(ctx context.Context, host string) ([]netip.Addr, error)
	allowAddr  func(netip.Addr) bool
	timeout    time.Duration
	webChecks  bool
	sem        chan struct{}
	now        func() time.Time
	retryDelay time.Duration
}

func newProber(policy Policy) *prober {
	exclude := newTargetSet(policy.Exclude)
	return &prober{
		dial: (&net.Dialer{}).DialContext,
		lookup: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
		},
		allowAddr:  func(a netip.Addr) bool { return isPublicAddr(a) && !exclude.match(a.Unmap().String(), true) },
		timeout:    3 * time.Second,
		webChecks:  policy.WebChecks,
		sem:        make(chan struct{}, policy.Concurrency),
		now:        time.Now,
		retryDelay: time.Second,
	}
}

// checkEgress refuses to scan from a network that answers for every address.
func (p *prober) checkEgress(ctx context.Context) error {
	state, conn := p.connect(ctx, controlAddress, p.timeout)
	if conn != nil {
		_ = conn.Close()
	}
	if state == portOpen {
		return errTransparentProxy
	}
	return nil
}

func (p *prober) connect(ctx context.Context, address string, timeout time.Duration) (portState, net.Conn) {
	select {
	case p.sem <- struct{}{}:
		defer func() { <-p.sem }()
	case <-ctx.Done():
		return portFiltered, nil
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := p.dial(ctx, "tcp", address)
	if err == nil {
		return portOpen, conn
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return portClosed, nil
	}
	return portFiltered, nil
}

func (p *prober) probe(ctx context.Context, t probeTarget) probeResult {
	r := probeResult{target: t, state: map[int]portState{}, checked: map[string]bool{}}
	host := t.asset.Value
	if t.cname != "" {
		if _, err := p.lookup(ctx, t.cname); err == nil {
			r.checked[ruleKey(danglingRuleID, 0)] = true
		} else if dns := (*net.DNSError)(nil); errors.As(err, &dns) && dns.IsNotFound {
			r.add(danglingRuleID, CategoryDNS, "medium", 0, "CNAME 指向不存在的域名",
				fmt.Sprintf("%s 的 CNAME 指向 %s，但该域名无法解析", host, t.cname),
				"如果目标服务已下线，请删除该解析记录，避免被他人注册后接管子域名。")
		}
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		addrs, lookupErr := p.lookup(ctx, host)
		if lookupErr != nil {
			var dns *net.DNSError
			if errors.As(lookupErr, &dns) && dns.IsNotFound {
				// The name is gone, so nothing is reachable through it any more.
				for _, port := range append(t.ports, t.expected...) {
					r.state[port] = portClosed
				}
			}
			return r
		}
		for _, a := range addrs {
			// Every address must be allowed: one internal answer means split-horizon or rebinding.
			if !p.allowAddr(a) {
				r.warning = host + " 解析到非公网或已排除的地址，已跳过"
				return r
			}
		}
		if len(addrs) == 0 {
			return r
		}
		addr = addrs[0]
	} else if !p.allowAddr(addr) {
		r.warning = host + " 不是公网地址或已被排除，已跳过"
		return r
	}
	ip := addr.Unmap().String()

	ports := uniquePorts(append(append([]int{}, t.ports...), t.expected...))
	var mu sync.Mutex
	p.each(ports, func(port int) {
		state, conn := p.connect(ctx, net.JoinHostPort(ip, strconv.Itoa(port)), p.timeout)
		if conn != nil {
			_ = conn.Close()
		}
		mu.Lock()
		r.state[port] = state
		mu.Unlock()
	})
	for _, port := range t.expected {
		for attempt := 0; attempt < 2 && r.state[port] == portFiltered && ctx.Err() == nil; attempt++ {
			sleep(ctx, p.retryDelay)
			state, conn := p.connect(ctx, net.JoinHostPort(ip, strconv.Itoa(port)), 2*p.timeout)
			if conn != nil {
				_ = conn.Close()
			}
			r.state[port] = state
		}
	}
	open := r.openPorts()
	if len(open) >= tarpitMinimum && len(open)*10 >= len(ports)*8 {
		r.warning = fmt.Sprintf("%s 几乎所有端口都有应答（%d/%d），疑似防护设备代答，结果已忽略", host, len(open), len(ports))
		r.state = map[int]portState{}
		r.findings = nil
		return r
	}
	p.each(open, func(port int) {
		found, checked := p.inspect(ctx, host, ip, port)
		mu.Lock()
		defer mu.Unlock()
		r.findings = append(r.findings, found...)
		for _, key := range checked {
			r.checked[ruleKey(key, port)] = true
		}
	})
	sort.Slice(r.findings, func(i, j int) bool {
		return ruleKey(r.findings[i].RuleID, r.findings[i].Port) < ruleKey(r.findings[j].RuleID, r.findings[j].Port)
	})
	return r
}

func (p *prober) each(ports []int, run func(int)) {
	sem := make(chan struct{}, perHostParallel)
	var wg sync.WaitGroup
	for _, port := range ports {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			run(port)
		}()
	}
	wg.Wait()
}

func sleep(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

func (r *probeResult) openPorts() []int {
	out := []int{}
	for port, state := range r.state {
		if state == portOpen {
			out = append(out, port)
		}
	}
	sort.Ints(out)
	return out
}

func (r *probeResult) add(rule, category, severity string, port int, title, evidence, advice string) {
	r.findings = append(r.findings, newFinding(rule, category, severity, port, title, evidence, advice))
}

func newFinding(rule, category, severity string, port int, title, evidence, advice string) database.Exposure {
	return database.Exposure{RuleID: rule, Category: category, Severity: severity, Port: port, Title: title,
		Evidence: truncate(evidence, 500), Recommendation: advice, Source: database.ExposureSourceProbe}
}

// gone reports whether a finding was conclusively disproved. egressOK must be
// false when nothing at all answered, which usually means our own network failed.
func (r *probeResult) gone(rule string, port int, egressOK bool) bool {
	if port > 0 {
		switch state, seen := r.state[port]; {
		case !seen:
			return false
		case state == portClosed:
			return true
		case state == portFiltered:
			return egressOK
		}
	}
	return r.checked[ruleKey(rule, port)]
}

const restrictAdvice = "关闭公网访问，或用安全组把来源限制为办公网、VPN、堡垒机地址。"

func (p *prober) inspect(ctx context.Context, host, ip string, port int) (found []database.Exposure, checked []string) {
	checked = append(checked, sensitivePortID)
	if rule, ok := sensitivePorts[port]; ok {
		found = append(found, newFinding(sensitivePortID, CategoryService, rule.severity, port, rule.name+" 对公网开放",
			fmt.Sprintf("从外部可建立 TCP 连接：%s:%d", ip, port), restrictAdvice))
	}
	switch port {
	case 6379:
		if reply, ok := p.exchange(ctx, ip, port, "PING\r\n"); ok {
			checked = append(checked, unauthorizedID)
			if strings.HasPrefix(reply, "+PONG") {
				found = append(found, unauthenticated(port, "Redis", "PING 返回 PONG，无需密码"))
			}
		}
		return found, checked
	case 11211:
		if reply, ok := p.exchange(ctx, ip, port, "version\r\n"); ok {
			checked = append(checked, unauthorizedID)
			if strings.HasPrefix(reply, "VERSION ") {
				found = append(found, unauthenticated(port, "Memcached", strings.TrimSpace(reply)))
			}
		}
		return found, checked
	case 21, 22, 23, 111, 135, 139, 389, 445, 512, 513, 873, 1433, 1521, 2049, 2181, 3306, 3389, 4369, 5432, 5672, 5900, 9042, 9092, 9300, 27017:
		return found, checked // not HTTP; do not send unexpected bytes
	}
	webFound, webChecked := p.inspectWeb(ctx, host, ip, port)
	return append(found, webFound...), append(checked, webChecked...)
}

func unauthenticated(port int, name, evidence string) database.Exposure {
	return newFinding(unauthorizedID, CategoryService, "critical", port, name+" 未授权访问", evidence, "立即关闭公网访问并开启认证；检查是否已被入侵。")
}

func (p *prober) exchange(ctx context.Context, ip string, port int, send string) (string, bool) {
	state, conn := p.connect(ctx, net.JoinHostPort(ip, strconv.Itoa(port)), p.timeout)
	if state != portOpen {
		return "", false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(p.timeout))
	if _, err := io.WriteString(conn, send); err != nil {
		return "", false
	}
	line, err := bufio.NewReaderSize(conn, 512).ReadString('\n')
	return line, err == nil
}

// handshake returns the peer certificate, or tlsOK=false when the port is plain text.
func (p *prober) handshake(ctx context.Context, host, ip string, port int) (cert *x509.Certificate, tlsOK, conclusive bool) {
	state, conn := p.connect(ctx, net.JoinHostPort(ip, strconv.Itoa(port)), p.timeout)
	if state != portOpen {
		return nil, false, false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * p.timeout))
	client := tls.Client(conn, p.tlsConfig(host))
	if err := client.HandshakeContext(ctx); err != nil {
		var record tls.RecordHeaderError
		return nil, false, errors.As(err, &record)
	}
	peers := client.ConnectionState().PeerCertificates
	if len(peers) == 0 {
		return nil, true, true
	}
	return peers[0], true, true
}

// tlsConfig skips verification on purpose: broken certificates are what we look for.
func (p *prober) tlsConfig(host string) *tls.Config {
	cfg := &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10} // #nosec G402
	if _, err := netip.ParseAddr(host); err != nil {
		cfg.ServerName = host
	}
	return cfg
}

func (p *prober) inspectWeb(ctx context.Context, host, ip string, port int) (found []database.Exposure, checked []string) {
	cert, isTLS, conclusive := p.handshake(ctx, host, ip, port)
	if conclusive {
		checked = append(checked, certExpiredID, certExpiringID, certMismatchID)
	}
	if cert != nil {
		found = append(found, p.certificateFindings(cert, host, port)...)
	}
	if !p.webChecks {
		return found, checked
	}
	scheme := "http"
	if isTLS {
		scheme = "https"
	}
	base := scheme + "://" + net.JoinHostPort(host, strconv.Itoa(port))
	client := &http.Client{
		Timeout: 3 * p.timeout,
		Transport: &http.Transport{
			// Always the vetted address, whatever the URL or DNS says now.
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				state, conn := p.connect(ctx, net.JoinHostPort(ip, strconv.Itoa(port)), p.timeout)
				if state != portOpen {
					return nil, errors.New("connection failed")
				}
				return conn, nil
			},
			TLSClientConfig:   p.tlsConfig(host),
			DisableKeepAlives: true,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 || req.URL.Host != via[0].URL.Host || req.URL.Scheme != scheme {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	get := func(path string) (httpPage, bool) { return fetchPage(ctx, client, base+path) }

	home, ok := get("/")
	if !ok {
		return found, checked
	}
	checked = append(checked, unauthorizedID, consoleRuleID, directoryListing)
	for _, c := range consoles {
		if c.match(home) {
			found = append(found, newFinding(consoleRuleID, CategoryAdmin, "medium", port, c.name+" 对公网开放", base+"/ 识别为 "+c.name, restrictAdvice))
			break
		}
	}
	if strings.HasPrefix(home.title, "Index of /") {
		found = append(found, newFinding(directoryListing, CategoryLeak, "medium", port, "Web 目录可被浏览", base+"/ 返回目录列表", "关闭 Web 服务器的目录浏览功能。"))
	}
	if home.status == http.StatusOK {
		switch {
		case strings.Contains(home.body, `"cluster_name"`) && strings.Contains(home.body, `"lucene_version"`):
			found = append(found, unauthenticated(port, "Elasticsearch", base+"/ 无需认证即返回集群信息"))
		case strings.Contains(home.body, `"couchdb"`) && strings.Contains(home.body, `"Welcome"`):
			found = append(found, newFinding(consoleRuleID, CategoryAdmin, "medium", port, "CouchDB 对公网开放", base+"/ 返回 CouchDB 欢迎信息", restrictAdvice))
		}
	}
	for _, check := range pathChecks {
		page, ok := get(check.path)
		if !ok {
			continue
		}
		checked = append(checked, check.rule)
		if page.status != http.StatusOK {
			continue
		}
		if evidence := check.match(page); evidence != "" {
			found = append(found, newFinding(check.rule, check.category, check.severity, port, check.title, base+check.path+" "+evidence, check.advice))
		}
	}
	return found, checked
}

func (p *prober) certificateFindings(cert *x509.Certificate, host string, port int) []database.Exposure {
	const advice = "更新证书，并配置自动续期和到期提醒。"
	now := p.now()
	expiry := cert.NotAfter.Format("2006-01-02")
	switch {
	case now.After(cert.NotAfter):
		return []database.Exposure{newFinding(certExpiredID, CategoryCertificate, "medium", port, "HTTPS 证书已过期", "证书于 "+expiry+" 过期，主题："+cert.Subject.CommonName, advice)}
	case cert.NotAfter.Sub(now) < certWarnBefore:
		return []database.Exposure{newFinding(certExpiringID, CategoryCertificate, "low", port, "HTTPS 证书即将过期", "证书将于 "+expiry+" 过期，主题："+cert.Subject.CommonName, advice)}
	}
	if _, err := netip.ParseAddr(host); err != nil && cert.VerifyHostname(host) != nil {
		return []database.Exposure{newFinding(certMismatchID, CategoryCertificate, "low", port, "HTTPS 证书与域名不匹配", "证书主题："+cert.Subject.CommonName, "为该域名配置正确的证书；如果域名已停用，请删除解析。")}
	}
	return nil
}

var titlePattern = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

func fetchPage(ctx context.Context, client *http.Client, target string) (httpPage, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return httpPage{}, false
	}
	req.Header.Set("User-Agent", probeUserAgent)
	resp, err := client.Do(req)
	if err != nil {
		return httpPage{}, false
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, probeBodyLimit))
	if err != nil {
		return httpPage{}, false
	}
	page := httpPage{status: resp.StatusCode, header: resp.Header, body: string(body)}
	if m := titlePattern.FindStringSubmatch(page.body); m != nil {
		page.title = strings.TrimSpace(html.UnescapeString(m[1]))
	}
	return page, true
}

var envLine = regexp.MustCompile(`(?m)^\s*(?:export\s+)?([A-Z][A-Z0-9_]{2,})\s*=`)

func looksHTML(body string) bool {
	head := strings.ToLower(body[:min(len(body), 512)])
	return strings.Contains(head, "<html") || strings.Contains(head, "<!doctype")
}

// pathChecks validate content, so catch-all pages that answer 200 do not match.
// match returns evidence without any secret value, or "".
var pathChecks = []struct {
	rule, path, category, severity, title, advice string
	match                                         func(httpPage) string
}{
	{"web.git_exposed", "/.git/HEAD", CategoryLeak, "high", "Git 仓库可被下载", "禁止访问 .git 目录，并轮换仓库历史中出现过的密钥。", func(p httpPage) string {
		if strings.HasPrefix(p.body, "ref: refs/") {
			return "返回 Git 引用"
		}
		return ""
	}},
	{"web.env_exposed", "/.env", CategoryLeak, "critical", "环境变量文件可被下载", "删除该文件或禁止访问，并立即轮换其中的全部密钥。", func(p httpPage) string {
		if looksHTML(p.body) {
			return ""
		}
		names := []string{}
		for _, m := range envLine.FindAllStringSubmatch(p.body, 5) {
			names = append(names, m[1])
		}
		if len(names) < 2 {
			return ""
		}
		return "包含变量：" + strings.Join(names, "、") + "（值未记录）"
	}},
	{"web.actuator_exposed", "/actuator", CategoryLeak, "medium", "Spring Boot Actuator 对公网开放", "只保留 health 端点，其余端点移到内网管理端口。", func(p httpPage) string {
		if !strings.Contains(p.body, `"_links"`) || !strings.Contains(p.body, "/actuator") {
			return ""
		}
		for _, risky := range []string{"/actuator/env", "/actuator/heapdump"} {
			if strings.Contains(p.body, risky) {
				return "列出了高危端点 " + risky
			}
		}
		return "返回端点列表"
	}},
	{"web.swagger_exposed", "/v3/api-docs", CategoryLeak, "low", "接口文档对公网开放", "生产环境关闭 Swagger / OpenAPI 文档，或加上访问控制。", swaggerEvidence},
	{"web.swagger2_exposed", "/v2/api-docs", CategoryLeak, "low", "接口文档对公网开放", "生产环境关闭 Swagger / OpenAPI 文档，或加上访问控制。", swaggerEvidence},
	{"web.nacos_exposed", "/nacos/", CategoryAdmin, "high", "Nacos 控制台对公网开放", restrictAdvice, func(p httpPage) string {
		if p.title == "Nacos" {
			return "识别为 Nacos 控制台"
		}
		return ""
	}},
	{"web.druid_exposed", "/druid/index.html", CategoryAdmin, "medium", "Druid 监控页对公网开放", restrictAdvice, func(p httpPage) string {
		if strings.Contains(p.title, "Druid Stat") {
			return "识别为 Druid 监控页"
		}
		return ""
	}},
	{"service.docker_unauthenticated", "/version", CategoryService, "critical", "容器管理接口未授权访问", "立即关闭公网访问并开启双向 TLS；检查是否已被入侵。", func(p httpPage) string {
		if strings.Contains(p.body, `"ApiVersion"`) && strings.Contains(p.body, `"GoVersion"`) {
			return "无需认证即返回 Docker 版本"
		}
		if strings.Contains(p.body, `"etcdserver"`) {
			return "无需认证即返回 etcd 版本"
		}
		return ""
	}},
}

func swaggerEvidence(p httpPage) string {
	if !looksHTML(p.body) && strings.Contains(p.body, `"paths"`) && (strings.Contains(p.body, `"openapi"`) || strings.Contains(p.body, `"swagger"`)) {
		return "返回接口定义"
	}
	return ""
}

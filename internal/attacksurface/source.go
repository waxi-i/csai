package attacksurface

import (
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"csai/internal/database"

	"github.com/go-sql-driver/mysql"
)

const (
	// SourcesFileName sits next to config.yaml, like the cloud accounts file.
	SourcesFileName = "asset_sources.yaml"

	sourcePrefix     = "mysql:" // cannot collide: account ids have no colon
	sourceRowLimit   = 100000
	sourceTimeout    = 2 * time.Minute
	inventoryMaxAge  = 7 * 24 * time.Hour
	suspiciousScope  = 10 // scopes smaller than this may shrink freely
	maxAddressPerRow = 50
)

// AssetSource is an external asset platform read through SELECT statements.
// Column aliases decide which field a value fills, see sourceColumns.
type AssetSource struct {
	ID       string        `yaml:"id"`
	Name     string        `yaml:"name"`
	Type     string        `yaml:"type"`
	Host     string        `yaml:"host"`
	Port     int           `yaml:"port"`
	Database string        `yaml:"database"`
	Username string        `yaml:"username"`
	Password string        `yaml:"password"`
	TLS      string        `yaml:"tls"` // required (default) | verify | off
	Scan     bool          `yaml:"scan"`
	Import   bool          `yaml:"import"`
	Disabled bool          `yaml:"disabled"`
	Queries  []SourceQuery `yaml:"queries"`

	managed bool // entered in the UI, not in the file
}

type SourceQuery struct {
	Name string `yaml:"name" json:"name"`
	SQL  string `yaml:"sql" json:"sql"`
}

func (s AssetSource) accountID() string { return sourcePrefix + s.ID }

var sourceColumns = []string{"address", "resource_id", "resource_type", "name", "provider", "account", "region",
	"responsible_person", "department", "business_system", "environment", "criticality", "tags"}

var selectPattern = regexp.MustCompile(`(?is)^\s*(select|with)\b`)

// LoadSources reads the file on every call, so edits apply without a restart.
func LoadSources(path string) ([]AssetSource, error) {
	var doc struct {
		Sources []AssetSource `yaml:"sources"`
	}
	if found, err := readSecretYAML(path, SourcesFileName, &doc); err != nil || !found {
		return nil, err
	}
	seen, active := map[string]bool{}, []AssetSource{}
	for i, src := range doc.Sources {
		if !accountIDPattern.MatchString(src.ID) {
			return nil, fmt.Errorf("第 %d 个数据源的 id 无效，只能用字母、数字、下划线和短横线", i+1)
		}
		if seen[src.ID] {
			return nil, fmt.Errorf("数据源 id 重复：%s", src.ID)
		}
		seen[src.ID] = true
		src.Name = firstNonEmpty(src.Name, src.ID)
		src.Host, src.Username, src.Password = expandSecret(src.Host), expandSecret(src.Username), expandSecret(src.Password)
		if src.Port == 0 {
			src.Port = 3306
		}
		src.TLS = firstNonEmpty(src.TLS, "required")
		if src.Type != "mysql" {
			return nil, fmt.Errorf("数据源 %s 的 type 无效，目前只支持 mysql", src.ID)
		}
		if src.Disabled {
			continue
		}
		if err := checkSource(&src); err != nil {
			return nil, err
		}
		active = append(active, src)
	}
	return active, nil
}

func checkSource(src *AssetSource) error {
	if src.Host == "" || src.Database == "" || src.Username == "" || src.Password == "" {
		return fmt.Errorf("数据源 %s 缺少 host、database、username 或 password", src.Name)
	}
	if src.TLS != "required" && src.TLS != "verify" && src.TLS != "off" {
		return fmt.Errorf("数据源 %s 的 tls 无效，可选 required / verify / off", src.Name)
	}
	if len(src.Queries) == 0 {
		return fmt.Errorf("数据源 %s 没有配置 queries", src.Name)
	}
	names := map[string]bool{}
	for _, q := range src.Queries {
		if !accountIDPattern.MatchString(q.Name) || names[q.Name] {
			return fmt.Errorf("数据源 %s 的查询名称无效或重复，只能用字母、数字、下划线和短横线", src.Name)
		}
		names[q.Name] = true
		if !selectPattern.MatchString(q.SQL) || fileSQLPattern.MatchString(q.SQL) || len(q.SQL) > 20000 {
			return fmt.Errorf("数据源 %s 的查询 %s 必须是只读的 SELECT", src.Name, q.Name)
		}
	}
	return nil
}

func (s AssetSource) dsn() (*mysql.Config, error) {
	c := mysql.NewConfig()
	c.Net, c.Addr = "tcp", net.JoinHostPort(s.Host, strconv.Itoa(s.Port))
	c.DBName, c.User, c.Passwd = s.Database, s.Username, s.Password
	c.Timeout, c.ReadTimeout = 10*time.Second, sourceTimeout
	c.Logger = log.New(io.Discard, "", 0) // failures are reported in the run
	switch s.TLS {
	case "required":
		c.TLS = &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12} // encrypted; certificate not checked
	case "verify":
		c.TLS = &tls.Config{ServerName: s.Host, MinVersion: tls.VersionTLS12}
	}
	return c, nil
}

// fetchMySQL runs one statement in a read-only transaction.
func fetchMySQL(ctx context.Context, src AssetSource, query string) ([]map[string]string, error) {
	ctx, cancel := context.WithTimeout(ctx, sourceTimeout)
	defer cancel()
	config, err := src.dsn()
	if err != nil {
		return nil, err
	}
	connector, err := mysql.NewConnector(config)
	if err != nil {
		return nil, err
	}
	db := sql.OpenDB(connector)
	defer db.Close()
	db.SetMaxOpenConns(1)
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	columns, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	for i := range columns {
		columns[i] = strings.ToLower(columns[i])
		if !slices.Contains(sourceColumns, columns[i]) {
			return nil, fmt.Errorf("不认识的列 %s，请用 AS 改成：%s", truncate(columns[i], 40), strings.Join(sourceColumns, "、"))
		}
	}
	if !slices.Contains(columns, "address") {
		return nil, errors.New("查询缺少 address 列（公网 IP 或域名）")
	}
	values, targets := make([]sql.NullString, len(columns)), make([]any, len(columns))
	for i := range values {
		targets[i] = &values[i]
	}
	out := []map[string]string{}
	for rows.Next() {
		if len(out) >= sourceRowLimit {
			return nil, fmt.Errorf("结果超过 %d 行，请收窄查询", sourceRowLimit)
		}
		if err := rows.Scan(targets...); err != nil {
			return nil, err
		}
		row := map[string]string{}
		for i, c := range columns {
			row[c] = strings.TrimSpace(values[i].String)
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func describeSourceError(err error) string {
	var me *mysql.MySQLError
	if errors.As(err, &me) {
		switch me.Number {
		case 1044, 1045, 1142, 1143:
			return fmt.Sprintf("账号或权限错误（MySQL %d）", me.Number)
		}
		return truncate(fmt.Sprintf("MySQL %d：%s", me.Number, me.Message), 200)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "连接或查询超时"
	}
	return truncate(err.Error(), 200)
}

// sourceTypes maps the platform's type names to the ones the UI and path graph know.
func sourceType(kind, provider string) string {
	switch k := strings.ToLower(kind); k {
	case "ecs", "ec2":
		if provider == ProviderAWS {
			return "ec2"
		}
		if provider == ProviderUCloud {
			return "uhost"
		}
		return "ecs"
	case "slb":
		return "clb"
	case "domain":
		return "dns"
	case "eip", "clb", "alb", "nlb", "elb", "ulb", "nat", "rds", "udb", "uhost", "dns", "bucket":
		return k
	}
	return "instance"
}

type sourceAddress struct {
	ip, domain string
	port       int
}

// parseAddresses reads the free-form address column: lists separated by commas or
// line breaks, with optional port or URL scheme. Placeholders such as None are not errors.
func parseAddresses(value string) (out []sourceAddress, invalid int) {
	for _, part := range strings.FieldsFunc(value, func(r rune) bool { return strings.ContainsRune(",;，；、|\n\r\t ", r) }) {
		if slices.Contains([]string{"none", "null", "nil", "-", "n/a"}, strings.ToLower(part)) {
			continue
		}
		if len(out) >= maxAddressPerRow {
			invalid++
			continue
		}
		host, port := part, 0
		if strings.Contains(part, "://") {
			u, err := url.Parse(part)
			if err != nil {
				invalid++
				continue
			}
			host = u.Host
		}
		if h, p, err := net.SplitHostPort(host); err == nil {
			n, err := strconv.Atoi(p)
			if err != nil || n < 1 || n > 65535 {
				invalid++
				continue
			}
			host, port = h, n
		}
		if addr, err := netip.ParseAddr(host); err == nil {
			if isPublicAddr(addr) { // internal addresses are not part of the attack surface
				out = append(out, sourceAddress{ip: addr.Unmap().String(), port: port})
			}
			continue
		}
		probe := database.Asset{Domain: strings.TrimSuffix(host, ".")}
		if database.PrepareAsset(&probe) != nil || !strings.Contains(probe.Domain, ".") {
			invalid++
			continue
		}
		out = append(out, sourceAddress{domain: probe.Domain, port: port})
	}
	return out, invalid
}

var sourceValueAliases = map[string]string{
	"生产": "production", "生产环境": "production", "prod": "production", "预发": "staging", "预发布": "staging", "pre": "staging", "stage": "staging",
	"测试": "testing", "测试环境": "testing", "test": "testing", "开发": "development", "开发环境": "development", "dev": "development",
	"核心": "critical", "重要": "high", "高": "high", "一般": "medium", "中": "medium", "低": "low",
}

func sourceValue(value string, allowed ...string) string {
	value = strings.ToLower(value)
	if alias := sourceValueAliases[value]; alias != "" {
		value = alias
	}
	if slices.Contains(allowed, value) {
		return value
	}
	return ""
}

type sourceResult struct {
	Rows      int
	Invalid   int
	Resources []database.SurfaceResource
	Edges     []database.SurfaceEdge
	Library   []*database.Asset
}

// convertRows turns platform rows into inventory. A scope is one account and
// type, so that one broken collector of the platform does not affect the others.
func convertRows(src AssetSource, query string, rows []map[string]string) sourceResult {
	result := sourceResult{Rows: len(rows)}
	type entry struct {
		r     database.SurfaceResource
		addrs []sourceAddress
		row   map[string]string
	}
	entries := []entry{}
	for _, row := range rows {
		addrs, invalid := parseAddresses(row["address"])
		result.Invalid += invalid
		if len(addrs) == 0 {
			continue
		}
		provider := strings.ToLower(row["provider"])
		if collectors[provider] == nil {
			provider = "mysql"
		}
		kind := sourceType(row["resource_type"], provider)
		id := firstNonEmpty(row["resource_id"], addrs[0].ip, addrs[0].domain)
		r := database.SurfaceResource{AccountID: src.accountID(), Provider: provider, Type: kind, ID: truncate(id, 200), Name: truncate(row["name"], 200),
			Key: resourceKey(kind, truncate(id, 200)), Region: strings.Trim(row["account"]+" / "+row["region"], " /"),
			SyncScope: query + "|" + row["account"] + "|" + strings.ToLower(row["resource_type"])}
		entries = append(entries, entry{r, addrs, row})
	}
	// Elastic addresses first: whatever else has the same address sits behind it.
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].r.Type == "eip" && entries[j].r.Type != "eip" })
	eips, library := map[string]string{}, map[string]*database.Asset{}
	for _, e := range entries {
		names := 0
		for i, a := range e.addrs {
			if a.port > 0 {
				e.r.Ports = append(e.r.Ports, a.port)
			}
			if a.ip != "" {
				if e.r.Type == "eip" {
					eips[a.ip] = e.r.Key
				} else if front := eips[a.ip]; front != "" {
					result.Edges = append(result.Edges, database.SurfaceEdge{AccountID: e.r.AccountID, SyncScope: e.r.SyncScope, From: front, To: e.r.Key})
				}
				if e.r.Type == "eip" || eips[a.ip] == "" {
					e.r.PublicIPs = append(e.r.PublicIPs, a.ip)
				}
			} else if names++; names == 1 {
				e.r.Domain = a.domain
			} else { // a resource has one name; further ones become their own row
				extra := e.r
				extra.ID, extra.Name = fmt.Sprintf("%s#%d", e.r.ID, i), firstNonEmpty(e.r.Name, e.r.ID)
				extra.Key, extra.Domain, extra.PublicIPs = resourceKey(extra.Type, extra.ID), a.domain, nil
				extra.Ports = nil
				if a.port > 0 {
					extra.Ports = []int{a.port}
				}
				result.Resources = append(result.Resources, extra)
			}
			asset := &database.Asset{IP: a.ip, Domain: a.domain, Title: e.r.Name, Source: src.accountID(), SourceQuery: strings.Trim(e.row["account"]+"/"+e.r.ID, "/"),
				ResponsiblePerson: truncate(e.row["responsible_person"], 255), Department: truncate(e.row["department"], 255), BusinessSystem: truncate(e.row["business_system"], 255),
				Environment: sourceValue(e.row["environment"], "production", "staging", "testing", "development", "other"),
				Criticality: sourceValue(e.row["criticality"], "critical", "high", "medium", "low")}
			for _, tag := range append([]string{e.row["account"], e.row["resource_type"]}, strings.FieldsFunc(e.row["tags"], func(r rune) bool { return r == ',' || r == '，' })...) {
				if tag = truncate(strings.TrimSpace(tag), 60); tag != "" && len(asset.Tags) < 30 {
					asset.Tags = append(asset.Tags, tag)
				}
			}
			if database.PrepareAsset(asset) == nil {
				library[a.ip+a.domain] = asset // later rows are the hosts behind an EIP and carry the better name
			}
		}
		e.r.Ports = uniquePorts(e.r.Ports)
		if len(e.r.Ports) == 0 && e.r.Domain != "" && e.r.Type == "rds" {
			e.r.Ports = []int{1433, 3306, 5432} // the platform does not say which engine
		}
		result.Resources = append(result.Resources, e.r)
	}
	keys := make([]string, 0, len(library))
	for k := range library {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		result.Library = append(result.Library, library[k])
	}
	return result
}

// trustedScopes returns the scopes whose missing rows may be dropped. A scope
// that vanished or lost more than half of its rows looks like a broken
// collector: its rows are kept until they are older than inventoryMaxAge.
func trustedScopes(query string, old, current []database.SurfaceResource, now time.Time) (completed, suspicious []string) {
	before, after := map[string]int{}, map[string]int{}
	for _, r := range old {
		if strings.HasPrefix(r.SyncScope, query+"|") {
			before[r.SyncScope] += 0
			if now.Sub(r.UpdatedAt) < inventoryMaxAge {
				before[r.SyncScope]++
			}
		}
	}
	for _, r := range current {
		after[r.SyncScope]++
		before[r.SyncScope] += 0
	}
	for scope, n := range before {
		if (after[scope] == 0 && n > 0) || (n >= suspiciousScope && after[scope]*2 < n) {
			suspicious = append(suspicious, scope)
		} else {
			completed = append(completed, scope)
		}
	}
	sort.Strings(completed)
	sort.Strings(suspicious)
	return completed, suspicious
}

func (s *Service) syncSources(ctx context.Context, run *database.SurfaceRun) error {
	sources, err := s.loadSources()
	if err != nil {
		return err
	}
	if len(sources) == 0 {
		return nil
	}
	stored, err := s.db.ListSurfaceResources()
	if err != nil {
		return err
	}
	for _, src := range sources {
		old := []database.SurfaceResource{}
		for _, r := range stored {
			if r.AccountID == src.accountID() {
				old = append(old, r)
			}
		}
		for _, q := range src.Queries {
			label := src.Name + " " + q.Name
			s.stage(run, "同步数据源："+label)
			rows, err := s.fetchSource(ctx, src, q.SQL)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err != nil {
				run.Warnings = append(run.Warnings, label+"："+describeSourceError(err)+"，保留上次结果")
				continue
			}
			result := convertRows(src, q.Name, rows)
			if len(result.Resources) == 0 {
				run.Warnings = append(run.Warnings, label+"：没有返回可用的公网地址，按采集异常处理，保留上次结果")
				continue
			}
			completed, suspicious := trustedScopes(q.Name, old, result.Resources, time.Now())
			if len(suspicious) > 0 {
				names := []string{}
				for _, scope := range suspicious[:min(len(suspicious), 5)] {
					names = append(names, strings.ReplaceAll(strings.TrimPrefix(scope, q.Name+"|"), "|", " "))
				}
				run.Warnings = append(run.Warnings, fmt.Sprintf("%s：%d 组数据消失或减少一半以上（%s），可能是平台采集失败，缺少的资产保留最多 7 天", label, len(suspicious), strings.Join(names, "、")))
			}
			if result.Invalid > 0 {
				run.Warnings = append(run.Warnings, fmt.Sprintf("%s：%d 个地址格式无效，已跳过", label, result.Invalid))
			}
			if err := s.db.ReplaceSurfaceInventory(src.accountID(), completed, result.Resources, result.Edges); err != nil {
				return err
			}
			if src.Import {
				imported, err := s.db.UpsertAssets(result.Library, "", true)
				if err != nil {
					return err
				}
				run.Stats["library_created"] += imported.Created
			}
			run.Stats["source_resources"] += len(result.Resources)
		}
	}
	return nil
}

// SourceInfo is what the UI may see: no host, user or password.
type SourceInfo struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Type    string   `json:"type"`
	Scan    bool     `json:"scan"`
	Import  bool     `json:"import"`
	Queries []string `json:"queries"`
	Managed bool     `json:"managed"`
}

func (s *Service) Sources() ([]SourceInfo, error) {
	sources, err := s.loadSources()
	if err != nil {
		return nil, err
	}
	out := []SourceInfo{}
	for _, src := range sources {
		info := SourceInfo{ID: src.ID, Name: src.Name, Type: src.Type, Scan: src.Scan, Import: src.Import, Managed: src.managed, Queries: []string{}}
		for _, q := range src.Queries {
			info.Queries = append(info.Queries, q.Name)
		}
		out = append(out, info)
	}
	return out, nil
}

// SourceTest reports what a query would deliver, without storing anything.
type SourceTest struct {
	Query     string         `json:"query"`
	Error     string         `json:"error,omitempty"`
	Rows      int            `json:"rows"`
	Invalid   int            `json:"invalid"`
	PublicIPs int            `json:"public_ips"`
	Domains   int            `json:"domains"`
	Types     map[string]int `json:"types"`
}

var ErrSourceNotFound = errors.New("数据源不存在或已停用")

func (s *Service) TestSource(ctx context.Context, id string) ([]SourceTest, error) {
	sources, err := s.loadSources()
	if err != nil {
		return nil, err
	}
	for _, src := range sources {
		if src.ID != id {
			continue
		}
		out := []SourceTest{}
		for _, q := range src.Queries {
			test := SourceTest{Query: q.Name, Types: map[string]int{}}
			rows, err := s.fetchSource(ctx, src, q.SQL)
			if err != nil {
				test.Error = describeSourceError(err)
				out = append(out, test)
				continue
			}
			result := convertRows(src, q.Name, rows)
			test.Rows, test.Invalid = result.Rows, result.Invalid
			for _, a := range result.Library {
				if a.IP != "" {
					test.PublicIPs++
				} else {
					test.Domains++
				}
			}
			for _, r := range result.Resources {
				test.Types[r.Type]++
			}
			out = append(out, test)
		}
		return out, nil
	}
	return nil, ErrSourceNotFound
}

// withoutCovered drops platform rows for addresses that a cloud account already
// describes, so the same entry is not counted as two paths.
func withoutCovered(resources []database.SurfaceResource) []database.SurfaceResource {
	covered := map[string]bool{}
	for _, r := range resources {
		if !strings.HasPrefix(r.AccountID, sourcePrefix) {
			for _, ip := range r.PublicIPs {
				covered[ip] = true
			}
			covered[r.Domain] = true
		}
	}
	covered[""] = false
	out := make([]database.SurfaceResource, 0, len(resources))
	for _, r := range resources {
		if strings.HasPrefix(r.AccountID, sourcePrefix) && (covered[r.Domain] || slices.ContainsFunc(r.PublicIPs, func(ip string) bool { return covered[ip] })) {
			continue
		}
		out = append(out, r)
	}
	return out
}

func sourcesPath(configPath string) string {
	return filepath.Join(filepath.Dir(AccountsPath(configPath)), SourcesFileName)
}

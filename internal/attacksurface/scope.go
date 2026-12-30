package attacksurface

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/robfig/cron/v3"
)

const (
	maxExpandedTargets = 4096
	maxExtraPorts      = 2000
)

// Policy is the single scan policy of the installation.
type Policy struct {
	ScheduleEnabled bool     `json:"schedule_enabled"`
	CronExpr        string   `json:"cron_expr"`
	WindowStart     string   `json:"window_start"` // HH:MM, empty = any time
	WindowEnd       string   `json:"window_end"`
	IncludeCloud    bool     `json:"include_cloud"`
	AllowTargets    []string `json:"allow_targets"` // IP, CIDR, domain or *.domain
	Exclude         []string `json:"exclude"`
	ExtraPorts      string   `json:"extra_ports"` // 8000-8100,9999
	WebChecks       bool     `json:"web_checks"`
	Concurrency     int      `json:"concurrency"`
}

func DefaultPolicy() Policy {
	return Policy{CronExpr: "0 3 * * *", IncludeCloud: true, WebChecks: true, Concurrency: 100, AllowTargets: []string{}, Exclude: []string{}}
}

var (
	cronParser    = cron.NewParser(cron.Minute | cron.Hour | cron.Dom | cron.Month | cron.Dow | cron.Descriptor)
	domainPattern = regexp.MustCompile(`^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$`)
	clockPattern  = regexp.MustCompile(`^([01]\d|2[0-3]):[0-5]\d$`)
)

func validDomain(name string) bool { return len(name) <= 253 && domainPattern.MatchString(name) }

func ParsePolicy(raw string) (Policy, error) {
	p := DefaultPolicy()
	if raw == "" {
		return p, nil
	}
	err := json.Unmarshal([]byte(raw), &p)
	return p, err
}

// Normalize validates user input and returns the canonical policy.
func (p Policy) Normalize() (Policy, error) {
	p.CronExpr = strings.TrimSpace(p.CronExpr)
	if p.ScheduleEnabled || p.CronExpr != "" {
		if _, err := cronParser.Parse(p.CronExpr); err != nil {
			return p, fmt.Errorf("定时表达式无效")
		}
	}
	if (p.WindowStart == "") != (p.WindowEnd == "") {
		return p, fmt.Errorf("时间窗需要同时填写开始和结束")
	}
	if p.WindowStart != "" && (!clockPattern.MatchString(p.WindowStart) || !clockPattern.MatchString(p.WindowEnd) || p.WindowStart == p.WindowEnd) {
		return p, fmt.Errorf("时间窗格式应为 HH:MM，且开始和结束不能相同")
	}
	if p.Concurrency == 0 {
		p.Concurrency = 100
	}
	if p.Concurrency < 1 || p.Concurrency > 500 {
		return p, fmt.Errorf("并发数必须在 1-500 之间")
	}
	if _, err := parsePorts(p.ExtraPorts); err != nil {
		return p, err
	}
	var err error
	if p.AllowTargets, err = normalizeTargets(p.AllowTargets, false); err != nil {
		return p, err
	}
	if p.Exclude, err = normalizeTargets(p.Exclude, true); err != nil {
		return p, err
	}
	if _, err := expandTargets(p.AllowTargets); err != nil {
		return p, err
	}
	return p, nil
}

func (p Policy) next(from time.Time) *time.Time {
	if !p.ScheduleEnabled {
		return nil
	}
	schedule, err := cronParser.Parse(p.CronExpr)
	if err != nil {
		return nil
	}
	next := schedule.Next(from)
	return &next
}

// window reports whether now is inside the allowed hours and when they end.
func (p Policy) window(now time.Time) (inside bool, end time.Time) {
	if p.WindowStart == "" {
		return true, time.Time{}
	}
	at := func(clock string, day int) time.Time {
		h, _ := strconv.Atoi(clock[:2])
		m, _ := strconv.Atoi(clock[3:])
		return time.Date(now.Year(), now.Month(), now.Day()+day, h, m, 0, 0, now.Location())
	}
	for _, day := range []int{-1, 0} { // yesterday's window may cross midnight
		start, stop := at(p.WindowStart, day), at(p.WindowEnd, day)
		if stop.Before(start) {
			stop = at(p.WindowEnd, day+1)
		}
		if !now.Before(start) && now.Before(stop) {
			return true, stop
		}
	}
	return false, time.Time{}
}

func parsePorts(text string) ([]int, error) {
	out := []int{}
	for _, part := range strings.FieldsFunc(text, func(r rune) bool { return r == ',' || r == '，' || r == ' ' || r == '\n' }) {
		left, right, isRange := strings.Cut(part, "-")
		from, err := strconv.Atoi(left)
		to := from
		if err == nil && isRange {
			to, err = strconv.Atoi(right)
		}
		if err != nil || from < 1 || to > 65535 || from > to {
			return nil, fmt.Errorf("端口 %q 无效", truncate(part, 20))
		}
		if len(out)+to-from+1 > maxExtraPorts {
			return nil, fmt.Errorf("额外端口最多 %d 个", maxExtraPorts)
		}
		for port := from; port <= to; port++ {
			out = append(out, port)
		}
	}
	return uniquePorts(out), nil
}

func normalizeTargets(items []string, exclude bool) ([]string, error) {
	out, seen := []string{}, map[string]bool{}
	for _, item := range items {
		item = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(item), "."))
		if item == "" || seen[item] {
			continue
		}
		seen[item] = true
		if prefix, ok := parseTargetPrefix(item); ok {
			if !exclude && (!prefix.Addr().Is4() || !isPublicAddr(prefix.Addr()) || prefix.Bits() < 16) {
				return nil, fmt.Errorf("目标 %s 不是公网 IPv4 地址，或网段大于 /16", item)
			}
			out = append(out, item)
			continue
		}
		if !validDomain(strings.TrimPrefix(item, "*.")) {
			return nil, fmt.Errorf("目标 %q 无效，请填写 IP、网段、域名或 *.域名", truncate(item, 60))
		}
		out = append(out, item)
	}
	return out, nil
}

func parseTargetPrefix(item string) (netip.Prefix, bool) {
	if prefix, err := netip.ParsePrefix(item); err == nil {
		return prefix.Masked(), true
	}
	if addr, err := netip.ParseAddr(item); err == nil {
		return netip.PrefixFrom(addr.Unmap(), addr.Unmap().BitLen()), true
	}
	return netip.Prefix{}, false
}

// expandTargets lists concrete hosts; wildcards only authorise, they do not enumerate.
func expandTargets(items []string) ([]string, error) {
	out := []string{}
	for _, item := range items {
		if strings.HasPrefix(item, "*.") {
			continue
		}
		prefix, ok := parseTargetPrefix(item)
		if !ok {
			out = append(out, item)
			continue
		}
		for addr := prefix.Addr(); prefix.Contains(addr); addr = addr.Next() {
			if len(out) >= maxExpandedTargets {
				return nil, fmt.Errorf("展开后的目标超过 %d 个，请缩小网段", maxExpandedTargets)
			}
			out = append(out, addr.String())
		}
	}
	return out, nil
}

// targetSet matches hosts against IPs, networks, domains and wildcards.
type targetSet struct {
	prefixes []netip.Prefix
	domains  []string
	wild     []string
}

func newTargetSet(items []string) targetSet {
	var s targetSet
	for _, item := range items {
		if prefix, ok := parseTargetPrefix(item); ok {
			s.prefixes = append(s.prefixes, prefix)
		} else if base, ok := strings.CutPrefix(item, "*."); ok {
			s.wild = append(s.wild, base)
		} else {
			s.domains = append(s.domains, item)
		}
	}
	return s
}

// match treats a plain domain literally, or together with its subdomains when
// the set is an exclusion list: excluding too much is the safe direction.
func (s targetSet) match(host string, subdomains bool) bool {
	host = strings.ToLower(host)
	if addr, err := netip.ParseAddr(host); err == nil {
		for _, p := range s.prefixes {
			if p.Contains(addr.Unmap()) {
				return true
			}
		}
		return false
	}
	for _, d := range s.domains {
		if host == d || (subdomains && strings.HasSuffix(host, "."+d)) {
			return true
		}
	}
	for _, d := range s.wild {
		if strings.HasSuffix(host, "."+d) || (subdomains && host == d) {
			return true
		}
	}
	return false
}

var reservedPrefixes = func() []netip.Prefix {
	out := []netip.Prefix{}
	for _, text := range []string{
		"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
	} {
		out = append(out, netip.MustParsePrefix(text))
	}
	return out
}()

// isPublicAddr rejects private, loopback, link-local (cloud metadata), CGNAT
// and documentation ranges, so a probe can never be aimed inside.
func isPublicAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return false
	}
	for _, p := range reservedPrefixes {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

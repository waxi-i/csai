package attacksurface

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"csai/internal/database"
	"csai/internal/project"

	"github.com/google/uuid"
	"go.uber.org/zap"
)

const (
	ModeFull  = "full"
	ModeSync  = "sync"
	ModeProbe = "probe"

	runLimit       = 6 * time.Hour
	maxRunWarnings = 200
	hostParallel   = 24
)

var ErrRunActive = errors.New("已有扫描任务在运行")

// ErrAccountInUse rejects purging an account that is still configured.
var ErrAccountInUse = errors.New("云账号仍在配置中，或没有可清除的数据")

// Service owns the only scan of this installation; one runs at a time.
type Service struct {
	db           *database.DB
	logger       *zap.Logger
	accountsPath string
	sourcesPath  string
	connections  sync.Mutex
	fetchSource  func(context.Context, AssetSource, string) ([]map[string]string, error)
	transport    http.RoundTripper
	newProber    func(Policy) *prober

	mu     sync.Mutex
	active *database.SurfaceRun
	cancel context.CancelFunc
	closed bool
	wg     sync.WaitGroup
	stop   chan struct{}
}

func NewService(db *database.DB, configPath string, logger *zap.Logger) *Service {
	return &Service{db: db, logger: logger, accountsPath: AccountsPath(configPath), sourcesPath: sourcesPath(configPath), fetchSource: fetchMySQL, transport: http.DefaultTransport, newProber: newProber, stop: make(chan struct{})}
}

// Start closes runs of a previous process and begins the schedule loop.
func (s *Service) Start() {
	if err := s.db.FailInterruptedSurfaceRuns(); err != nil {
		s.logger.Warn("清理中断的资产暴露任务失败", zap.Error(err))
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		ticker := time.NewTicker(20 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-s.stop:
				return
			case now := <-ticker.C:
				s.tick(now)
			}
		}
	}()
}

// Close cancels a running scan and waits until it has saved its state.
func (s *Service) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	close(s.stop)
	if s.cancel != nil {
		s.cancel()
	}
	s.mu.Unlock()
	s.wg.Wait()
}

func (s *Service) tick(now time.Time) {
	policy, next, err := s.Policy()
	if err != nil || !policy.ScheduleEnabled {
		return
	}
	if next == nil {
		_ = s.db.SetSurfaceNextRun(policy.next(now))
		return
	}
	if next.After(now) {
		return
	}
	// Advance first, so a failing start is not retried every tick.
	if err := s.db.SetSurfaceNextRun(policy.next(now)); err != nil {
		s.logger.Warn("更新资产暴露下次执行时间失败", zap.Error(err))
		return
	}
	if _, err := s.StartRun(ModeFull, "schedule", ""); err != nil {
		s.logger.Warn("定时资产暴露扫描未启动", zap.Error(err))
	}
}

func (s *Service) Policy() (Policy, *time.Time, error) {
	raw, next, err := s.db.GetSurfacePolicyJSON()
	if err != nil {
		return Policy{}, nil, err
	}
	policy, err := ParsePolicy(raw)
	return policy, next, err
}

func (s *Service) SavePolicy(policy Policy) (Policy, *time.Time, error) {
	policy, err := policy.Normalize()
	if err != nil {
		return policy, nil, err
	}
	raw, err := json.Marshal(policy)
	if err != nil {
		return policy, nil, err
	}
	next := policy.next(time.Now())
	return policy, next, s.db.SaveSurfacePolicyJSON(string(raw), next)
}

// AccountInfo is what the UI may see: never a key.
type AccountInfo struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Provider string   `json:"provider"`
	Regions  []string `json:"regions"`
	Managed  bool     `json:"managed"`
}

func (s *Service) Accounts() ([]AccountInfo, error) {
	accounts, err := s.loadAccounts()
	if err != nil {
		return nil, err
	}
	out := []AccountInfo{}
	for _, a := range accounts {
		out = append(out, AccountInfo{a.ID, a.Name, a.Provider, append([]string{}, a.Regions...), a.managed})
	}
	return out, nil
}

// StaleAccounts lists accounts that still have inventory but are no longer
// configured, or are disabled.
func (s *Service) StaleAccounts() ([]AccountInfo, error) {
	active, err := s.activeAccounts()
	if err != nil {
		return nil, err
	}
	sources, err := s.loadSources()
	if err != nil {
		return nil, err
	}
	for _, src := range sources {
		active[src.accountID()] = true
	}
	resources, err := s.db.ListSurfaceResources()
	if err != nil {
		return nil, err
	}
	names := map[string]string{} // disabled ones; a deleted one is only known by its id
	connections, err := s.Connections()
	if err != nil {
		return nil, err
	}
	for _, c := range connections {
		id := c.ID
		if c.Kind == ConnectionMySQL {
			id = c.source().accountID()
		}
		names[id] = c.Name
	}
	out := []AccountInfo{}
	for _, r := range resources {
		if !active[r.AccountID] {
			active[r.AccountID] = true
			out = append(out, AccountInfo{ID: r.AccountID, Name: firstNonEmpty(names[r.AccountID], r.AccountID), Provider: r.Provider, Regions: []string{}})
		}
	}
	return out, nil
}

func (s *Service) activeAccounts() (map[string]bool, error) {
	accounts, err := s.loadAccounts()
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, a := range accounts {
		out[a.ID] = true
	}
	return out, nil
}

// PurgeAccount forgets the inventory of a stale account.
func (s *Service) PurgeAccount(id string) error {
	stale, err := s.StaleAccounts()
	if err != nil {
		return err
	}
	for _, a := range stale {
		if a.ID == id {
			return s.db.PurgeSurfaceAccount(id)
		}
	}
	return ErrAccountInUse
}

func (s *Service) StartRun(mode, trigger, user string) (*database.SurfaceRun, error) {
	if mode != ModeFull && mode != ModeSync && mode != ModeProbe {
		return nil, fmt.Errorf("扫描模式无效")
	}
	policy, _, err := s.Policy()
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, errors.New("服务正在关闭")
	}
	if s.active != nil {
		return nil, ErrRunActive
	}
	run := &database.SurfaceRun{ID: uuid.NewString(), Mode: mode, Trigger: trigger, TriggeredBy: user, Status: "running",
		StartedAt: time.Now(), Stats: map[string]int{}, Warnings: []string{}}
	if err := s.db.CreateSurfaceRun(run); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), runLimit)
	s.active, s.cancel = run, cancel
	started := *run
	started.Stats, started.Warnings = map[string]int{}, []string{}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.execute(ctx, run, policy)
		cancel()
		s.mu.Lock()
		s.active, s.cancel = nil, nil
		s.mu.Unlock()
	}()
	return &started, nil
}

// CancelRun reports whether the given run was active.
func (s *Service) CancelRun(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active == nil || s.active.ID != id {
		return false
	}
	s.cancel()
	return true
}

func (s *Service) execute(ctx context.Context, run *database.SurfaceRun, policy Policy) {
	parent := ctx
	err := func() (err error) {
		defer func() {
			if r := recover(); r != nil {
				s.logger.Error("资产暴露扫描异常", zap.Any("panic", r), zap.Stack("stack"))
				err = errors.New("扫描内部错误，详见服务日志")
			}
		}()
		if run.Trigger == "schedule" {
			inside, end := policy.window(time.Now())
			if !inside {
				return errors.New("当前不在允许的扫描时间窗内")
			}
			if !end.IsZero() {
				var cancel context.CancelFunc
				ctx, cancel = context.WithDeadline(ctx, end)
				defer cancel()
			}
		}
		if run.Mode != ModeProbe && policy.IncludeCloud {
			if err := s.syncCloud(ctx, run); err != nil {
				return err
			}
		}
		if run.Mode != ModeProbe {
			if err := s.syncSources(ctx, run); err != nil {
				return err
			}
		}
		s.stage(run, "整理公网资产")
		targets, err := s.reconcile(policy)
		if err != nil {
			return err
		}
		run.Stats["public_assets"] = len(targets)
		if run.Mode == ModeSync {
			return nil
		}
		return s.probe(ctx, run, policy, targets)
	}()
	now := time.Now()
	run.FinishedAt, run.Stage = &now, ""
	switch {
	case errors.Is(parent.Err(), context.Canceled):
		run.Status, run.Error = "cancelled", "任务已取消，已完成的结果会保留"
	case ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded):
		run.Status, run.Error = "partial", "到达时间上限，剩余目标未扫描"
	case err != nil:
		run.Status, run.Error = "failed", err.Error()
	case len(run.Warnings) > 0:
		run.Status = "partial"
	default:
		run.Status = "completed"
	}
	if len(run.Warnings) > maxRunWarnings {
		run.Warnings = append(run.Warnings[:maxRunWarnings:maxRunWarnings], fmt.Sprintf("另有 %d 条提示未显示", len(run.Warnings)-maxRunWarnings))
	}
	if err := s.db.SaveSurfaceRun(run); err != nil {
		s.logger.Error("保存资产暴露任务失败", zap.Error(err))
	}
	s.logger.Info("资产暴露扫描结束", zap.String("run_id", run.ID), zap.String("status", run.Status), zap.Any("stats", run.Stats))
}

func (s *Service) stage(run *database.SurfaceRun, text string) {
	run.Stage = text
	if err := s.db.SaveSurfaceRun(run); err != nil {
		s.logger.Warn("保存资产暴露任务进度失败", zap.Error(err))
	}
}

func (s *Service) syncCloud(ctx context.Context, run *database.SurfaceRun) error {
	accounts, err := s.loadAccounts()
	if err != nil {
		return err
	}
	stale, err := s.StaleAccounts()
	if err != nil {
		return err
	}
	for _, a := range stale {
		run.Warnings = append(run.Warnings, fmt.Sprintf("云账号 %s 不在当前配置中或已停用：保留上次结果，不再探测；确认下线后可在「数据接入」里清除", a.Name))
	}
	for i, account := range accounts {
		s.stage(run, fmt.Sprintf("同步云账号 %d/%d：%s", i+1, len(accounts), account.Name))
		inv, err := SyncAccount(ctx, account, s.transport)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			run.Warnings = append(run.Warnings, account.Name+"："+describeCloudError(err))
			continue
		}
		if err := s.db.ReplaceSurfaceInventory(account.ID, inv.Completed, inv.Resources, inv.Edges); err != nil {
			return err
		}
		created, err := s.db.UpsertExposures(run.ID, inv.Findings)
		if err != nil {
			return err
		}
		resolved, err := s.db.ResolveCloudExposures(run.ID, account.ID, inv.Completed)
		if err != nil {
			return err
		}
		run.Stats["accounts"]++
		run.Stats["resources"] += len(inv.Resources)
		run.Stats["new_exposures"] += created
		run.Stats["resolved_exposures"] += resolved
		run.Warnings = append(run.Warnings, inv.Warnings...)
	}
	return nil
}

// reconcile derives the authorised public assets: resources of our own cloud
// accounts, plus what the policy explicitly allows. Everything else is refused.
func (s *Service) reconcile(policy Policy) ([]probeTarget, error) {
	extra, err := parsePorts(policy.ExtraPorts)
	if err != nil {
		return nil, err
	}
	base := uniquePorts(append(defaultPorts(), extra...))
	exclude, allow := newTargetSet(policy.Exclude), newTargetSet(policy.AllowTargets)
	index, order := map[string]*probeTarget{}, []string{}
	add := func(a database.SurfaceAsset, ports []int) *probeTarget {
		a.Value = strings.ToLower(a.Value)
		if t := index[a.Value]; t != nil {
			t.ports = uniquePorts(append(t.ports, ports...))
			return t
		}
		index[a.Value] = &probeTarget{asset: a, ports: uniquePorts(ports)}
		order = append(order, a.Value)
		return index[a.Value]
	}
	// Known cloud assets always stay listed. Those out of scope are only held back
	// from probing: a released cloud address may already belong to someone else.
	active := map[string]bool{}
	if policy.IncludeCloud {
		if active, err = s.activeAccounts(); err != nil {
			return nil, err
		}
	}
	sources, err := s.loadSources()
	if err != nil {
		return nil, err
	}
	for _, src := range sources {
		active[src.accountID()] = src.Scan
	}
	probing, now := map[string]bool{}, time.Now()
	resources, err := s.db.ListSurfaceResources()
	if err != nil {
		return nil, err
	}
	edges, err := s.db.ListSurfaceEdges()
	if err != nil {
		return nil, err
	}
	cnames := map[string]string{}
	for _, e := range edges {
		if name, ok := strings.CutPrefix(e.To, "domain:"); ok && strings.HasPrefix(e.From, "dns:") {
			cnames[strings.TrimPrefix(e.From, "dns:")] = name
		}
	}
	// Cloud accounts before asset platforms, then EIP rows first, so a shared
	// address is attributed to the EIP.
	rank := func(r database.SurfaceResource) int {
		n := 0
		if strings.HasPrefix(r.AccountID, sourcePrefix) {
			n += 2
		}
		if r.Type != "eip" {
			n++
		}
		return n
	}
	sort.SliceStable(resources, func(i, j int) bool { return rank(resources[i]) < rank(resources[j]) })
	for _, r := range resources {
		live := active[r.AccountID] && now.Sub(r.UpdatedAt) < inventoryMaxAge
		a := database.SurfaceAsset{Provider: r.Provider, AccountID: r.AccountID, Region: r.Region, ResourceType: r.Type, ResourceID: r.ID, ResourceName: r.Name}
		for _, ip := range r.PublicIPs {
			a.Kind, a.Value = "ip", ip
			probing[ip] = probing[ip] || live
			add(a, append(append([]int{}, base...), r.Ports...))
		}
		if r.Domain == "" {
			continue
		}
		a.Kind, a.Value = "domain", r.Domain
		probing[strings.ToLower(r.Domain)] = probing[strings.ToLower(r.Domain)] || live
		ports := append([]int{80, 443}, r.Ports...)
		switch r.Type {
		case "rds":
			ports = r.Ports
		case "bucket":
			a.Kind, ports = "bucket", nil
		}
		if t := add(a, ports); t != nil && r.Type == "dns" {
			t.cname = cnames[r.Domain]
		}
	}
	listed, err := expandTargets(policy.AllowTargets)
	if err != nil {
		return nil, err
	}
	for _, host := range listed {
		probing[strings.ToLower(host)] = true
		add(manualAsset(host), portsFor(host, base))
	}
	library, err := s.libraryHosts(allow)
	if err != nil {
		return nil, err
	}
	for _, host := range library {
		probing[strings.ToLower(host)] = true
		add(manualAsset(host), portsFor(host, base))
	}
	assets, targets := []database.SurfaceAsset{}, []probeTarget{}
	for _, value := range order {
		t := index[value]
		excluded := exclude.match(value, true)
		if excluded && t.asset.AccountID == "" {
			continue
		}
		assets = append(assets, t.asset)
		if probing[value] && !excluded {
			targets = append(targets, *t)
		}
	}
	return targets, s.db.ReconcileSurfaceAssets(assets)
}

func manualAsset(host string) database.SurfaceAsset {
	a := database.SurfaceAsset{Kind: "domain", Value: host, ResourceType: "manual"}
	if _, err := netip.ParseAddr(host); err == nil {
		a.Kind = "ip"
	}
	return a
}

// portsFor scans a name only on web ports: its address may be shared with others.
func portsFor(host string, base []int) []int {
	if _, err := netip.ParseAddr(host); err == nil {
		return base
	}
	return []int{80, 443}
}

// libraryHosts returns active library assets the policy authorises. The scope
// exclusions of the asset's project still apply.
func (s *Service) libraryHosts(allow targetSet) ([]string, error) {
	if len(allow.wild)+len(allow.prefixes)+len(allow.domains) == 0 {
		return nil, nil
	}
	out, guards := []string{}, map[string]*project.TargetScopeGuard{}
	for offset := 0; ; offset += 100 {
		items, total, err := s.db.ListAssets(100, offset, database.AssetListFilter{Status: "active"}, database.RBACListAccess{Scope: database.RBACScopeAll})
		if err != nil {
			return nil, err
		}
		for _, a := range items {
			host := firstNonEmpty(a.Domain, a.IP)
			if host == "" || !allow.match(host, false) {
				continue
			}
			if a.ProjectID != "" {
				if guards[a.ProjectID] == nil {
					proj, err := s.db.GetProject(a.ProjectID)
					if err != nil {
						continue
					}
					guards[a.ProjectID] = project.BuildTargetScopeGuardFromProject(proj)
				}
				if guards[a.ProjectID].CheckHostOrIP(host) != nil {
					continue
				}
			}
			out = append(out, host)
		}
		if len(items) == 0 || offset+len(items) >= total {
			return out, nil
		}
	}
}

func (s *Service) probe(ctx context.Context, run *database.SurfaceRun, policy Policy, targets []probeTarget) error {
	open, _, err := s.db.ListExposures(database.ExposureFilter{Source: database.ExposureSourceProbe}, 0, 0)
	if err != nil {
		return err
	}
	previous := map[string][]*database.Exposure{}
	for _, e := range open {
		if e.Status != database.ExposureResolved {
			previous[strings.ToLower(e.Target)] = append(previous[strings.ToLower(e.Target)], e)
		}
	}
	queue := []probeTarget{}
	for _, t := range targets {
		if len(t.ports) == 0 && t.cname == "" {
			continue
		}
		for _, e := range previous[t.asset.Value] {
			if e.Port > 0 {
				t.expected = append(t.expected, e.Port)
			}
		}
		t.expected = uniquePorts(t.expected)
		queue = append(queue, t)
	}
	if len(queue) == 0 {
		return errors.New("没有可探测的目标：请先配置云账号，把数据源的 scan 设为 true，或在扫描策略里填写授权目标")
	}
	p := s.newProber(policy)
	s.stage(run, "检查扫描出口")
	if err := p.checkEgress(ctx); err != nil {
		return err
	}
	results := make(chan probeResult)
	go func() {
		defer close(results)
		sem := make(chan struct{}, hostParallel)
		var wg sync.WaitGroup
		for _, t := range queue {
			if ctx.Err() != nil {
				break
			}
			wg.Add(1)
			sem <- struct{}{}
			go func() {
				defer wg.Done()
				defer func() { <-sem }()
				r := p.probe(ctx, t)
				if ctx.Err() == nil { // a cut-off probe proves nothing
					results <- r
				}
			}()
		}
		wg.Wait()
	}()
	// Findings are saved as they arrive; closing waits until egress is proven.
	done, egressOK := []probeResult{}, false
	var saveErr error
	lastStage := time.Time{}
	for r := range results {
		done = append(done, r)
		if saveErr != nil {
			continue
		}
		ports := r.openPorts()
		egressOK = egressOK || len(ports) > 0
		run.Stats["probed"]++
		run.Stats["open_ports"] += len(ports)
		if r.warning != "" {
			run.Warnings = append(run.Warnings, r.warning)
		} else {
			saveErr = s.db.SetSurfaceOpenPorts(r.target.asset.Value, ports)
		}
		for i := range r.findings {
			a, e := r.target.asset, &r.findings[i]
			e.Target, e.Provider, e.AccountID, e.Region = a.Value, a.Provider, a.AccountID, a.Region
			e.ResourceKey, e.ResourceName = resourceKey(a.ResourceType, a.ResourceID), a.ResourceName
		}
		if saveErr == nil && len(r.findings) > 0 {
			var created int
			created, saveErr = s.db.UpsertExposures(run.ID, r.findings)
			run.Stats["new_exposures"] += created
		}
		if time.Since(lastStage) > 2*time.Second {
			lastStage = time.Now()
			s.stage(run, fmt.Sprintf("外部探测 %d/%d", len(done), len(queue)))
		}
	}
	if saveErr != nil {
		return saveErr
	}
	if ctx.Err() == nil && !egressOK && len(previous) > 0 {
		run.Warnings = append(run.Warnings, "本次没有任何端口应答，可能是扫描出口断网；超时的端口不会标记为已修复")
	}
	resolved := []string{}
	for _, r := range done {
		if r.warning != "" {
			continue
		}
		found := map[string]bool{}
		for _, e := range r.findings {
			found[ruleKey(e.RuleID, e.Port)] = true
		}
		for _, e := range previous[r.target.asset.Value] {
			if e.Status == database.ExposureOpen && !found[ruleKey(e.RuleID, e.Port)] && r.gone(e.RuleID, e.Port, egressOK) {
				resolved = append(resolved, e.ID)
			}
		}
	}
	if err := s.db.ResolveExposures(resolved, "复扫未再发现"); err != nil {
		return err
	}
	run.Stats["resolved_exposures"] += len(resolved)
	return ctx.Err()
}

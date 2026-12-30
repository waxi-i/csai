package attacksurface

import (
	"bufio"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"csai/internal/database"

	"go.uber.org/zap"
)

func TestPolicyScope(t *testing.T) {
	for _, bad := range []string{"10.0.0.1", "127.0.0.1", "169.254.169.254", "100.64.1.1", "8.0.0.0/8", "http://x", "*"} {
		p := DefaultPolicy()
		p.AllowTargets = []string{bad}
		if _, err := p.Normalize(); err == nil {
			t.Errorf("%s must be refused", bad)
		}
	}
	p := DefaultPolicy()
	p.AllowTargets, p.Exclude = []string{" 8.8.8.0/30 ", "Example.com", "*.corp.cn"}, []string{"10.0.0.0/8", "pay.example.com"}
	p, err := p.Normalize()
	if err != nil {
		t.Fatal(err)
	}
	if hosts, _ := expandTargets(p.AllowTargets); strings.Join(hosts, ",") != "8.8.8.0,8.8.8.1,8.8.8.2,8.8.8.3,example.com" {
		t.Errorf("expanded = %v", hosts)
	}
	allow, exclude := newTargetSet(p.AllowTargets), newTargetSet(p.Exclude)
	if !allow.match("a.corp.cn", false) || allow.match("corp.cn", false) || allow.match("www.example.com", false) || allow.match("evilcorp.cn", false) {
		t.Error("allow list must be literal")
	}
	if !exclude.match("x.pay.example.com", true) || !exclude.match("10.1.1.1", true) {
		t.Error("exclusions must cover subdomains and networks")
	}
}

func TestPolicyWindow(t *testing.T) {
	p := Policy{WindowStart: "23:00", WindowEnd: "05:00"}
	at := func(h int) time.Time { return time.Date(2026, 1, 2, h, 30, 0, 0, time.Local) }
	for hour, want := range map[int]bool{23: true, 2: true, 5: false, 12: false} {
		if inside, end := p.window(at(hour)); inside != want || (inside && end.Hour() != 5) {
			t.Errorf("%d:30 inside=%v end=%v", hour, inside, end)
		}
	}
}

// lab maps public-looking addresses to local listeners, so scope checks stay real.
type lab struct {
	routes  map[string]string // ip:port -> local address
	refused map[string]bool
	names   map[string]string
	down    atomic.Bool
}

func (l *lab) prober(policy Policy) *prober {
	p := newProber(policy)
	p.timeout, p.retryDelay = time.Second, time.Millisecond
	p.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		if local := l.routes[address]; local != "" && !l.down.Load() {
			return (&net.Dialer{}).DialContext(ctx, network, local)
		}
		if l.refused[address] && !l.down.Load() {
			return nil, &net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}
		}
		return nil, context.DeadlineExceeded
	}
	p.lookup = func(_ context.Context, host string) ([]netip.Addr, error) {
		if ip := l.names[host]; ip != "" {
			return []netip.Addr{netip.MustParseAddr(ip)}, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return p
}

func fakeRedis(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				if line, _ := bufio.NewReader(conn).ReadString('\n'); strings.HasPrefix(line, "PING") {
					_, _ = conn.Write([]byte("+PONG\r\n"))
				}
			}()
		}
	}()
	return l.Addr().String()
}

func rules(r probeResult) map[string]database.Exposure {
	out := map[string]database.Exposure{}
	for _, e := range r.findings {
		out[ruleKey(e.RuleID, e.Port)] = e
	}
	return out
}

func TestProbeFindsAndDoesNotLeak(t *testing.T) {
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("X-Jenkins", "2.1")
		case "/.env":
			_, _ = w.Write([]byte("DB_HOST=db\nDB_PASSWORD=hunter2\n"))
		default:
			_, _ = w.Write([]byte("<html><title>catch-all</title>ref: refs/ _links swagger</html>"))
		}
	}))
	defer web.Close()
	secure := httptest.NewTLSServer(http.NotFoundHandler())
	defer secure.Close()
	l := &lab{routes: map[string]string{
		"8.8.8.1:6379": fakeRedis(t), "8.8.8.1:8080": web.Listener.Addr().String(), "8.8.8.1:443": secure.Listener.Addr().String(),
	}, names: map[string]string{"app.example.org": "8.8.8.1", "inside.example.org": "10.0.0.8"}}
	p := l.prober(DefaultPolicy())
	r := p.probe(context.Background(), probeTarget{asset: database.SurfaceAsset{Value: "8.8.8.1"}, ports: defaultPorts()})
	got := rules(r)
	for _, want := range []string{"service.sensitive_port|6379", "service.unauthenticated|6379", "web.admin_console|8080", "web.env_exposed|8080"} {
		if _, ok := got[want]; !ok {
			t.Errorf("missing %s in %v", want, got)
		}
	}
	if len(got) != 4 {
		t.Errorf("catch-all page produced false findings: %v", got)
	}
	if e := got["web.env_exposed|8080"].Evidence; strings.Contains(e, "hunter2") || !strings.Contains(e, "DB_PASSWORD") {
		t.Errorf("evidence must name variables but not values: %s", e)
	}
	r = p.probe(context.Background(), probeTarget{asset: database.SurfaceAsset{Value: "app.example.org"}, ports: []int{443}, cname: "gone.example.net"})
	got = rules(r)
	if _, ok := got["tls.certificate_mismatch|443"]; !ok {
		t.Errorf("certificate mismatch not found: %v", got)
	}
	if _, ok := got["dns.dangling_cname|0"]; !ok {
		t.Errorf("dangling CNAME not found: %v", got)
	}
	r = p.probe(context.Background(), probeTarget{asset: database.SurfaceAsset{Value: "inside.example.org"}, ports: []int{443}})
	if r.warning == "" || len(r.state) != 0 {
		t.Errorf("a name resolving inside must not be probed: %+v", r)
	}
}

func TestProbeGuards(t *testing.T) {
	open := httptest.NewServer(http.NotFoundHandler())
	defer open.Close()
	addr := open.Listener.Addr().String()
	l := &lab{routes: map[string]string{controlAddress: addr}}
	if err := l.prober(DefaultPolicy()).checkEgress(context.Background()); err == nil {
		t.Error("a transparent proxy must stop the scan")
	}
	for _, port := range defaultPorts() {
		l.routes["8.8.8.9:"+strconv.Itoa(port)] = addr
	}
	r := l.prober(DefaultPolicy()).probe(context.Background(), probeTarget{asset: database.SurfaceAsset{Value: "8.8.8.9"}, ports: defaultPorts()})
	if r.warning == "" || len(r.findings) != 0 {
		t.Errorf("a host answering on every port must be ignored: %+v", r.findings)
	}
}

func waitRun(t *testing.T, s *Service, mode string) *database.SurfaceRun {
	t.Helper()
	run, err := s.StartRun(mode, "manual", "tester")
	if err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		s.mu.Lock()
		idle := s.active == nil
		s.mu.Unlock()
		if idle {
			runs, err := s.db.ListSurfaceRuns(10)
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range runs {
				if r.ID == run.ID {
					return r
				}
			}
		}
	}
	t.Fatal("run did not finish")
	return nil
}

func TestScanLifecycle(t *testing.T) {
	dir := t.TempDir()
	db, err := database.NewDB(filepath.Join(dir, "asm.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	web := httptest.NewServer(http.NotFoundHandler())
	defer web.Close()
	l := &lab{routes: map[string]string{"47.1.1.1:6379": fakeRedis(t), "47.1.1.1:80": web.Listener.Addr().String()}, refused: map[string]bool{}}
	eips := `{"EipAddresses":{"EipAddress":[{"AllocationId":"eip-1","IpAddress":"47.1.1.1","InstanceId":"i-1","InstanceType":"EcsInstance"}]}}`
	cloud := fakeCloud{t, map[string]string{
		"vpc DescribeEipAddresses":           eips,
		"ecs DescribeInstances":              `{"Instances":{"Instance":[{"InstanceId":"i-1","InstanceName":"app","EipAddress":{"IpAddress":"47.1.1.1"},"SecurityGroupIds":{"SecurityGroupId":["sg-1"]}}]}}`,
		"ecs DescribeSecurityGroupAttribute": `{"Permissions":{"Permission":[{"IpProtocol":"ALL","PortRange":"-1/-1","SourceCidrIp":"0.0.0.0/0","Policy":"Accept"}]}}`,
	}}
	accounts := "accounts: [{id: acc, provider: aliyun, access_key_id: a, access_key_secret: b, regions: [cn-hangzhou]}]"
	if err := os.WriteFile(filepath.Join(dir, AccountsFileName), []byte(accounts), 0o600); err != nil {
		t.Fatal(err)
	}
	s := NewService(db, filepath.Join(dir, "config.yaml"), zap.NewNop())
	s.transport, s.newProber = cloud, l.prober
	defer s.Close()
	count := func(status string) int {
		_, total, err := db.ListExposures(database.ExposureFilter{Status: status}, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		return total
	}

	run := waitRun(t, s, ModeFull)
	// partial: this identity may not read load balancers, databases, DNS and OSS
	if run.Status != "partial" || run.Stats["open_ports"] != 2 || count("open") != 3 {
		t.Fatalf("first run: %+v open=%d", run, count("open"))
	}

	// Our own network fails: nothing may be reported as fixed.
	l.down.Store(true)
	waitRun(t, s, ModeProbe)
	if count("open") != 3 {
		t.Fatalf("an outage resolved findings: open=%d", count("open"))
	}
	l.down.Store(false)

	// Losing the permission must not look like a fix either.
	saved := cloud.replies["ecs DescribeInstances"]
	delete(cloud.replies, "ecs DescribeInstances")
	waitRun(t, s, ModeSync)
	if count("open") != 3 {
		t.Fatalf("a permission error resolved findings: open=%d", count("open"))
	}
	cloud.replies["ecs DescribeInstances"] = saved

	// The Redis port is closed by a firewall that drops packets; port 80 still proves egress.
	redis := l.routes["47.1.1.1:6379"]
	delete(l.routes, "47.1.1.1:6379")
	run = waitRun(t, s, ModeProbe)
	if count("open") != 1 || count("resolved") != 2 || run.Stats["resolved_exposures"] != 2 {
		t.Fatalf("closed port: open=%d resolved=%d %+v", count("open"), count("resolved"), run)
	}

	// It comes back: the same rows reopen.
	l.routes["47.1.1.1:6379"] = redis
	waitRun(t, s, ModeProbe)
	if count("open") != 3 || count("resolved") != 0 {
		t.Fatalf("reopen: open=%d resolved=%d", count("open"), count("resolved"))
	}

	// Configuration changes are not evidence of a fix, and must stop probing.
	for name, change := range map[string]func(*Policy){
		"cloud off": func(p *Policy) { p.IncludeCloud = false },
		"excluded":  func(p *Policy) { p.Exclude = []string{"47.1.1.1"} },
	} {
		policy := DefaultPolicy()
		change(&policy)
		if _, _, err := s.SavePolicy(policy); err != nil {
			t.Fatal(err)
		}
		if run = waitRun(t, s, ModeFull); run.Stats["public_assets"] != 0 || count("open") != 3 {
			t.Fatalf("%s: %+v open=%d", name, run, count("open"))
		}
	}
	if _, _, err := s.SavePolicy(DefaultPolicy()); err != nil {
		t.Fatal(err)
	}
	accountsPath := filepath.Join(dir, AccountsFileName)
	if err := os.Rename(accountsPath, accountsPath+".lost"); err != nil {
		t.Fatal(err)
	}
	run = waitRun(t, s, ModeFull)
	if stale, _ := s.StaleAccounts(); run.Stats["public_assets"] != 0 || count("open") != 3 || len(stale) != 1 || len(run.Warnings) != 1 {
		t.Fatalf("lost accounts file: %+v open=%d stale=%v", run, count("open"), stale)
	}
	if err := os.Rename(accountsPath+".lost", accountsPath); err != nil {
		t.Fatal(err)
	}
	if err := s.PurgeAccount("acc"); err != ErrAccountInUse {
		t.Fatalf("a configured account must not be purged: %v", err)
	}

	// The address is released.
	cloud.replies["vpc DescribeEipAddresses"] = `{"EipAddresses":{"EipAddress":[]}}`
	waitRun(t, s, ModeSync)
	if assets, _, _ := db.ListSurfaceAssets("", "", "", 0, 0); len(assets) != 0 || count("open") != 1 {
		t.Fatalf("released address: assets=%v open=%d", assets, count("open"))
	}
	_ = os.Remove(accountsPath)
	if err := s.PurgeAccount("acc"); err != nil || count("open") != 0 {
		t.Fatalf("purge: %v open=%d", err, count("open"))
	}
}

func TestExposureVulnerabilityCountsForAsset(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "link.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	asset := &database.Asset{IP: "47.1.1.1", Status: "active"}
	if _, err := db.UpsertAssets([]*database.Asset{asset}, ""); err != nil {
		t.Fatal(err)
	}
	if err := db.ReconcileSurfaceAssets([]database.SurfaceAsset{{Kind: "ip", Value: "47.1.1.1"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.UpsertExposures("run", []database.Exposure{{RuleID: "r", Severity: "high", Source: "probe", Target: "47.1.1.1", Port: 6379}}); err != nil {
		t.Fatal(err)
	}
	items, _, _ := db.ListExposures(database.ExposureFilter{}, 0, 0)
	if len(items) != 1 || items[0].AssetID != asset.ID {
		t.Fatalf("exposure not linked to the library asset: %+v", items)
	}
	vuln, err := db.CreateVulnerability(&database.Vulnerability{Title: "x", Severity: "high"})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.LinkExposureVulnerability(items[0].ID, vuln.ID); err != nil {
		t.Fatal(err)
	}
	if err := db.LinkExposureVulnerability(items[0].ID, "other"); err != database.ErrExposureTracked {
		t.Fatalf("second conversion must fail: %v", err)
	}
	risk := func() (int, string) {
		a, err := db.GetAsset(asset.ID, database.RBACListAccess{})
		if err != nil {
			t.Fatal(err)
		}
		return a.VulnerabilityCount, a.RiskLevel
	}
	if n, level := risk(); n != 1 || level != "high" {
		t.Fatalf("count=%d level=%s", n, level)
	}
	vuln.Status = "fixed"
	if err := db.UpdateVulnerability(vuln.ID, vuln); err != nil {
		t.Fatal(err)
	}
	if _, level := risk(); level == "high" {
		t.Fatal("fixing the vulnerability must lower the asset risk")
	}
}

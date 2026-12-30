package attacksurface

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"csai/internal/database"

	"go.uber.org/zap"
)

func TestLoadSourcesExample(t *testing.T) {
	raw, err := os.ReadFile("../../asset_sources.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), SourcesFileName)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSources(path); err == nil {
		t.Fatal("unset credentials must be refused")
	}
	for _, name := range []string{"HOST", "USER", "PASSWORD"} {
		t.Setenv("ASSET_DB_"+name, "x")
	}
	sources, err := LoadSources(path)
	if err != nil || len(sources) != 1 || len(sources[0].Queries) != 2 || sources[0].Scan || sources[0].TLS != "required" {
		t.Fatalf("sources=%+v err=%v", sources, err)
	}
	bad := strings.Replace(string(raw), "SELECT id AS resource_id, Type", "DELETE FROM x; SELECT id AS resource_id, Type", 1)
	_ = os.WriteFile(path, []byte(bad), 0o600)
	if _, err := LoadSources(path); err == nil {
		t.Fatal("only SELECT is allowed")
	}
}

func TestParseAddresses(t *testing.T) {
	for in, want := range map[string]string{
		"8.8.8.8":                           "8.8.8.8:0",
		"8.8.8.8,1.1.1.1\n9.9.9.9":          "8.8.8.8:0 1.1.1.1:0 9.9.9.9:0",
		"None":                              "",
		"10.0.0.1":                          "",
		"rm-1.Mysql.rds.aliyuncs.com":       "rm-1.mysql.rds.aliyuncs.com:0",
		"dds-1.x.com:3717,dds-2.x.com:3717": "dds-1.x.com:3717 dds-2.x.com:3717",
		"http://a.example.com:8080/x":       "a.example.com:8080",
	} {
		got := []string{}
		addrs, invalid := parseAddresses(in)
		for _, a := range addrs {
			got = append(got, fmt.Sprintf("%s%s:%d", a.ip, a.domain, a.port))
		}
		if strings.Join(got, " ") != want || invalid != 0 {
			t.Errorf("%q = %q invalid=%d", in, got, invalid)
		}
	}
	if _, invalid := parseAddresses("http://MQ_INST_1.x.com:80 localhost"); invalid != 2 {
		t.Errorf("invalid = %d", invalid)
	}
}

func platformRow(id, kind, account, address, name string) map[string]string {
	return map[string]string{"resource_id": id, "resource_type": kind, "account": account, "address": address, "name": name, "provider": "aliyun", "region": "r"}
}

func TestTrustedScopesRecover(t *testing.T) {
	now := time.Now()
	old := []database.SurfaceResource{{SyncScope: "q|a|ecs", UpdatedAt: now.Add(-8 * 24 * time.Hour)}, {SyncScope: "q|b|ecs", UpdatedAt: now}, {SyncScope: "other|c", UpdatedAt: now}}
	completed, suspicious := trustedScopes("q", old, nil, now)
	if strings.Join(completed, ",") != "q|a|ecs" || strings.Join(suspicious, ",") != "q|b|ecs" {
		t.Fatalf("completed=%v suspicious=%v", completed, suspicious)
	}
}

func TestSourceLifecycle(t *testing.T) {
	dir := t.TempDir()
	db, err := database.NewDB(filepath.Join(dir, "s.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	config := func(scan bool) {
		body := fmt.Sprintf("sources: [{id: cmdb, type: mysql, host: h, database: d, username: u, password: p, import: true, scan: %v, queries: [{name: cloud, sql: SELECT 1}]}]", scan)
		if err := os.WriteFile(filepath.Join(dir, SourcesFileName), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	config(false)
	web := httptest.NewServer(http.NotFoundHandler())
	defer web.Close()
	l := &lab{routes: map[string]string{"47.1.1.1:6379": fakeRedis(t), "47.1.1.2:80": web.Listener.Addr().String()}}
	rows := []map[string]string{platformRow("i-1", "ECS", "main", "47.1.1.1", "cache"), platformRow("e-1", "EIP", "main", "47.1.1.1", "eip"), platformRow("e-2", "EIP", "other", "47.1.1.2", "web"), platformRow("i-9", "ECS", "main", "None", "inner")}
	var fetchErr error
	s := NewService(db, filepath.Join(dir, "config.yaml"), zap.NewNop())
	s.newProber = l.prober
	s.fetchSource = func(context.Context, AssetSource, string) ([]map[string]string, error) { return rows, fetchErr }
	defer s.Close()
	open := func() []*database.Exposure {
		items, _, err := db.ListExposures(database.ExposureFilter{Status: "open"}, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		return items
	}

	run := waitRun(t, s, ModeFull)
	if len(open()) != 0 || run.Stats["public_assets"] != 0 || run.Stats["source_resources"] != 3 {
		t.Fatalf("scan: false must not probe: %+v", run)
	}
	assets, total, _ := db.ListAssets(10, 0, database.AssetListFilter{}, database.RBACListAccess{Scope: database.RBACScopeAll})
	if total != 2 {
		t.Fatalf("library = %d", total)
	}
	for _, a := range assets {
		if a.IP == "47.1.1.1" && a.Title != "cache" {
			t.Errorf("the host name must win over the EIP name: %s", a.Title)
		}
	}

	config(true)
	run = waitRun(t, s, ModeFull)
	if len(open()) != 2 || run.Status != "completed" {
		t.Fatalf("run=%+v open=%d", run, len(open()))
	}
	resources, _ := db.ListSurfaceResources()
	edges, _ := db.ListSurfaceEdges()
	paths := BuildPaths(resources, edges, open())
	if len(paths) != 2 || len(paths[0].Nodes) != 2 || paths[0].Severity != "critical" || paths[0].Nodes[1].Key != "ecs:i-1" {
		t.Fatalf("paths = %+v", paths)
	}

	// Neither a failed query, an empty table nor one missing account may look like a fix.
	full := rows
	for name, step := range map[string]func(){
		"error": func() { fetchErr = errors.New("down") }, "empty": func() { rows = nil }, "account gone": func() { rows = full[2:3] },
	} {
		rows, fetchErr = full, nil
		step()
		if run = waitRun(t, s, ModeSync); len(open()) != 2 || len(run.Warnings) != 1 || run.Stats["public_assets"] != 2 {
			t.Errorf("%s: open=%d run=%+v", name, len(open()), run)
		}
	}

	// Inventory that was not confirmed for a week is no longer probed.
	rows, fetchErr = full, errors.New("down")
	if _, err := db.Exec(`UPDATE attack_surface_resources SET updated_at=?`, time.Now().Add(-8*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if run = waitRun(t, s, ModeSync); run.Stats["public_assets"] != 0 || len(open()) != 2 {
		t.Errorf("stale inventory: open=%d run=%+v", len(open()), run)
	}
}

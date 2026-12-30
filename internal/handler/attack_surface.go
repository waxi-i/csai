package handler

import (
	"database/sql"
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"csai/internal/attacksurface"
	"csai/internal/audit"
	"csai/internal/database"
	"csai/internal/security"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

// AttackSurfaceHandler exposes the installation-wide exposure inventory. Access
// is limited to sessions with the "all" scope in the RBAC middleware.
type AttackSurfaceHandler struct {
	db      *database.DB
	service *attacksurface.Service
	audit   *audit.Service
	logger  *zap.Logger
}

func NewAttackSurfaceHandler(db *database.DB, service *attacksurface.Service, auditSvc *audit.Service, logger *zap.Logger) *AttackSurfaceHandler {
	return &AttackSurfaceHandler{db: db, service: service, audit: auditSvc, logger: logger}
}

func (h *AttackSurfaceHandler) fail(c *gin.Context, message string, err error) {
	h.logger.Error(message, zap.Error(err))
	c.JSON(http.StatusInternalServerError, gin.H{"error": message})
}

func (h *AttackSurfaceHandler) record(c *gin.Context, action, message, kind, id string, detail map[string]interface{}) {
	if h.audit != nil {
		h.audit.RecordOK(c, "attack_surface", action, message, kind, id, detail)
	}
}

func surfacePage(c *gin.Context) (page, size int) {
	page, _ = strconv.Atoi(c.DefaultQuery("page", "1"))
	size, _ = strconv.Atoi(c.DefaultQuery("page_size", "20"))
	return max(page, 1), min(max(size, 1), 100)
}

type surfaceCount struct {
	Key   string `json:"key"`
	Count int    `json:"count"`
}

func surfaceCounts(values map[string]int) []surfaceCount {
	out := []surfaceCount{}
	for k, n := range values {
		out = append(out, surfaceCount{k, n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Key < out[j].Key
	})
	return out
}

func (h *AttackSurfaceHandler) paths() ([]attacksurface.AttackPath, error) {
	resources, err := h.db.ListSurfaceResources()
	if err != nil {
		return nil, err
	}
	edges, err := h.db.ListSurfaceEdges()
	if err != nil {
		return nil, err
	}
	exposures, _, err := h.db.ListExposures(database.ExposureFilter{}, 0, 0)
	if err != nil {
		return nil, err
	}
	return attacksurface.BuildPaths(resources, edges, exposures), nil
}

func (h *AttackSurfaceHandler) Overview(c *gin.Context) {
	paths, err := h.paths()
	if err != nil {
		h.fail(c, "加载攻击路径失败", err)
		return
	}
	exposures, _, err := h.db.ListExposures(database.ExposureFilter{Status: database.ExposureOpen}, 0, 0)
	if err != nil {
		h.fail(c, "加载暴露点失败", err)
		return
	}
	assets, _, err := h.db.ListSurfaceAssets("", "", "", 0, 0)
	if err != nil {
		h.fail(c, "加载边界资产失败", err)
		return
	}
	runs, err := h.db.ListSurfaceRuns(1)
	if err != nil {
		h.fail(c, "加载扫描记录失败", err)
		return
	}
	severity, category, pathTypes := map[string]int{}, map[string]int{}, map[string]int{}
	risky, recent, weekAgo := map[string]bool{}, 0, time.Now().AddDate(0, 0, -7)
	for _, e := range exposures {
		severity[e.Severity]++
		category[e.Category]++
		risky[strings.ToLower(e.Target)] = true
		if e.FirstSeenAt.After(weekAgo) {
			recent++
		}
	}
	for _, p := range paths {
		pathTypes[p.Type]++
	}
	kinds, providers, riskyTypes := map[string]int{}, map[string]int{}, map[string]int{}
	pending, ports := 0, 0
	for _, a := range assets {
		kinds[a.Kind]++
		if a.Provider != "" {
			providers[a.Provider]++
		} else {
			providers["manual"]++
		}
		if a.Status == database.SurfaceAssetPending {
			pending++
		}
		ports += len(a.OpenPorts)
		if risky[strings.ToLower(a.Value)] {
			riskyTypes[a.ResourceType]++
		}
	}
	var last *database.SurfaceRun
	if len(runs) > 0 {
		last = runs[0]
	}
	c.JSON(http.StatusOK, gin.H{
		"exposures": len(exposures), "new_exposures_7d": recent, "severity": severity, "categories": surfaceCounts(category),
		"public_ips": kinds["ip"], "domains": kinds["domain"], "buckets": kinds["bucket"], "open_ports": ports, "pending_assets": pending,
		"providers": surfaceCounts(providers), "risky_assets": surfaceCounts(riskyTypes),
		"paths_total": len(paths), "path_types": surfaceCounts(pathTypes), "top_paths": paths[:min(len(paths), 5)], "last_run": last,
	})
}

func (h *AttackSurfaceHandler) Paths(c *gin.Context) {
	paths, err := h.paths()
	if err != nil {
		h.fail(c, "加载攻击路径失败", err)
		return
	}
	page, size := surfacePage(c)
	total, start := len(paths), min((page-1)*size, len(paths))
	c.JSON(http.StatusOK, gin.H{"paths": paths[start:min(start+size, total)], "total": total, "page": page, "page_size": size})
}

func (h *AttackSurfaceHandler) ListExposures(c *gin.Context) {
	page, size := surfacePage(c)
	items, total, err := h.db.ListExposures(database.ExposureFilter{
		Status: c.Query("status"), Severity: c.Query("severity"), Category: c.Query("category"), Provider: c.Query("provider"), Query: c.Query("q"),
	}, size, (page-1)*size)
	if err != nil {
		h.fail(c, "加载暴露点失败", err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"exposures": items, "total": total, "page": page, "page_size": size})
}

func (h *AttackSurfaceHandler) UpdateExposure(c *gin.Context) {
	var req struct {
		Status string `json:"status"`
		Note   string `json:"note"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请求格式无效"})
		return
	}
	req.Note = strings.TrimSpace(req.Note)
	if req.Status != database.ExposureOpen && req.Status != database.ExposureResolved && req.Status != database.ExposureIgnored {
		c.JSON(http.StatusBadRequest, gin.H{"error": "状态无效"})
		return
	}
	if len([]rune(req.Note)) > 500 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "备注最多 500 字"})
		return
	}
	if req.Status == database.ExposureIgnored && req.Note == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "忽略暴露点时请填写原因"})
		return
	}
	id := c.Param("id")
	if err := h.db.UpdateExposureStatus(id, req.Status, req.Note); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "暴露点不存在"})
			return
		}
		h.fail(c, "更新暴露点失败", err)
		return
	}
	h.record(c, "update_exposure", "更新暴露点状态", "exposure", id, map[string]interface{}{"status": req.Status, "note": req.Note})
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// ConvertExposure files a vulnerability for the exposure and links both ways.
func (h *AttackSurfaceHandler) ConvertExposure(c *gin.Context) {
	e, err := h.db.GetExposure(c.Param("id"))
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusNotFound, gin.H{"error": "暴露点不存在"})
		return
	}
	if err != nil {
		h.fail(c, "加载暴露点失败", err)
		return
	}
	target := e.Target
	if e.Port > 0 {
		target += ":" + strconv.Itoa(e.Port)
	}
	vuln := &database.Vulnerability{
		Title: e.Title + "（" + target + "）", Severity: e.Severity, Type: e.Category, Target: target, Evidence: e.Evidence,
		Description: "资产暴露管理发现：" + e.Title + "。\n资源：" + strings.TrimSpace(e.Provider+" "+e.Region+" "+e.ResourceName), Recommendation: e.Recommendation,
	}
	if e.AssetID != "" {
		if asset, err := h.db.GetAsset(e.AssetID, database.RBACListAccess{Scope: database.RBACScopeAll}); err == nil {
			vuln.ProjectID = asset.ProjectID
		}
	}
	created, err := h.db.CreateVulnerability(vuln)
	if err != nil {
		h.fail(c, "创建漏洞失败", err)
		return
	}
	if err := h.db.LinkExposureVulnerability(e.ID, created.ID); err != nil {
		if errors.Is(err, database.ErrExposureTracked) {
			// Lost the race with another click: drop the duplicate created above.
			_ = h.db.DeleteVulnerability(created.ID)
			c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
			return
		}
		h.fail(c, "关联漏洞失败", err)
		return
	}
	if session, ok := security.CurrentSession(c); ok {
		_ = h.db.SetResourceOwner("vulnerability", created.ID, session.UserID)
		_ = h.db.AssignResourceToUser(session.UserID, "vulnerability", created.ID)
	}
	h.db.NotifyVulnerabilityCreated(created)
	h.record(c, "convert_exposure", "暴露点转为漏洞", "exposure", e.ID, map[string]interface{}{"vulnerability_id": created.ID})
	c.JSON(http.StatusOK, gin.H{"vulnerability_id": created.ID})
}

func (h *AttackSurfaceHandler) ListAssets(c *gin.Context) {
	page, size := surfacePage(c)
	items, total, err := h.db.ListSurfaceAssets(c.Query("status"), c.Query("kind"), c.Query("q"), size, (page-1)*size)
	if err != nil {
		h.fail(c, "加载边界资产失败", err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"assets": items, "total": total, "page": page, "page_size": size})
}

type surfaceAssetAction struct {
	IDs    []string `json:"ids"`
	Action string   `json:"action"` // import | ignore | restore
}

// UpdateAssets imports boundary assets into the library, or hides them.
func (h *AttackSurfaceHandler) UpdateAssets(c *gin.Context) {
	var req surfaceAssetAction
	if err := c.ShouldBindJSON(&req); err != nil || len(req.IDs) == 0 || len(req.IDs) > 1000 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请选择 1-1000 个资产"})
		return
	}
	updated, err := 0, error(nil)
	switch req.Action {
	case "ignore":
		updated, err = h.db.SetSurfaceAssetStatus(req.IDs, database.SurfaceAssetIgnored)
	case "restore":
		updated, err = h.db.SetSurfaceAssetStatus(req.IDs, database.SurfaceAssetPending)
	case "import":
		if !security.SessionHasPermission(c, "asset:write") {
			c.JSON(http.StatusForbidden, gin.H{"error": "缺少 asset:write 权限"})
			return
		}
		updated, err = h.importAssets(c, req.IDs)
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "操作无效"})
		return
	}
	if err != nil {
		h.fail(c, "更新边界资产失败", err)
		return
	}
	h.record(c, req.Action+"_assets", "更新边界资产", "attack_surface_asset", "", map[string]interface{}{"count": updated})
	c.JSON(http.StatusOK, gin.H{"updated": updated})
}

func (h *AttackSurfaceHandler) importAssets(c *gin.Context, ids []string) (int, error) {
	wanted := map[string]bool{}
	for _, id := range ids {
		wanted[id] = true
	}
	all, _, err := h.db.ListSurfaceAssets("", "", "", 0, 0)
	if err != nil {
		return 0, err
	}
	owner := ""
	if session, ok := security.CurrentSession(c); ok {
		owner = session.UserID
	}
	updated := 0
	for _, a := range all {
		if !wanted[a.ID] || a.Status == database.SurfaceAssetManaged {
			continue
		}
		asset := &database.Asset{Title: a.ResourceName, Source: "attack_surface", SourceQuery: strings.Trim(a.Provider+"/"+a.AccountID+"/"+a.ResourceID, "/"), Status: "active", Tags: []string{}}
		if a.Provider != "" {
			asset.Tags = append(asset.Tags, a.Provider)
		}
		if a.Kind == "ip" {
			asset.IP = a.Value
		} else {
			asset.Domain = a.Value
		}
		if _, err := h.db.UpsertAssets([]*database.Asset{asset}, owner, true); err != nil {
			return updated, err
		}
		if err := h.db.LinkSurfaceAsset(a.ID, asset.ID); err != nil {
			return updated, err
		}
		updated++
	}
	return updated, nil
}

func (h *AttackSurfaceHandler) GetPolicy(c *gin.Context) {
	policy, next, err := h.service.Policy()
	if err != nil {
		h.fail(c, "加载扫描策略失败", err)
		return
	}
	// A broken accounts file is shown next to the policy, where it can be fixed.
	accounts, accountsErr := h.service.Accounts()
	stale, _ := h.service.StaleAccounts()
	sources, sourcesErr := h.service.Sources()
	sourcesMessage := ""
	if sourcesErr != nil {
		sourcesMessage = sourcesErr.Error()
	}
	message := ""
	if accountsErr != nil {
		message = accountsErr.Error()
	}
	c.JSON(http.StatusOK, gin.H{"policy": policy, "next_run_at": next, "accounts": accounts, "stale_accounts": stale, "sources": sources, "sources_error": sourcesMessage, "sources_file": attacksurface.SourcesFileName, "accounts_error": message, "accounts_file": attacksurface.AccountsFileName})
}

// connectionError maps form mistakes to 400 and hides everything else.
func (h *AttackSurfaceHandler) connectionError(c *gin.Context, message string, err error) {
	var input attacksurface.InputError
	switch {
	case errors.Is(err, attacksurface.ErrConnectionNotFound), errors.Is(err, attacksurface.ErrSourceNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
	case errors.As(err, &input):
		c.JSON(http.StatusBadRequest, gin.H{"error": input.Message})
	default:
		h.fail(c, message, err)
	}
}

// ListConnections returns accounts and sources entered in the UI, without secrets.
func (h *AttackSurfaceHandler) ListConnections(c *gin.Context) {
	items, err := h.service.Connections()
	if err != nil {
		h.fail(c, "加载接入配置失败", err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"connections": items})
}

// SaveConnection creates a connection, or updates the one named in the path.
func (h *AttackSurfaceHandler) SaveConnection(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 256<<10)
	var req attacksurface.Connection
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请求格式无效"}) // the parser error could quote a secret
		return
	}
	id := c.Param("id")
	newSecret := req.Password != "" || req.AccessKeySecret != ""
	saved, err := h.service.SaveConnection(id, req)
	if err != nil {
		h.connectionError(c, "保存接入配置失败", err)
		return
	}
	action, message := "create_connection", "新建数据接入"
	if id != "" {
		action, message = "update_connection", "修改数据接入"
	}
	h.record(c, action, message, "attack_surface_connection", saved.ID, map[string]interface{}{
		"name": saved.Name, "kind": saved.Kind, "provider": saved.Provider, "host": saved.Host, "database": saved.Database,
		"scan": saved.Scan, "import": saved.Import, "disabled": saved.Disabled, "credentials_changed": newSecret,
	})
	c.JSON(http.StatusOK, saved)
}

func (h *AttackSurfaceHandler) DeleteConnection(c *gin.Context) {
	id := c.Param("id")
	if err := h.service.DeleteConnection(id); err != nil {
		h.connectionError(c, "删除接入配置失败", err)
		return
	}
	h.record(c, "delete_connection", "删除数据接入", "attack_surface_connection", id, nil)
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// TestAccount reads a cloud account once without storing the result.
func (h *AttackSurfaceHandler) TestAccount(c *gin.Context) {
	id := c.Param("id")
	result, err := h.service.TestAccount(c.Request.Context(), id)
	if err != nil {
		h.connectionError(c, "测试云账号失败", err)
		return
	}
	h.record(c, "test_account", "测试云账号", "attack_surface_account", id, nil)
	c.JSON(http.StatusOK, result)
}

// TestSource runs the queries of a data source without storing the result.
func (h *AttackSurfaceHandler) TestSource(c *gin.Context) {
	id := c.Param("id")
	results, err := h.service.TestSource(c.Request.Context(), id)
	if errors.Is(err, attacksurface.ErrSourceNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	h.record(c, "test_source", "测试资产数据源", "attack_surface_source", id, nil)
	c.JSON(http.StatusOK, gin.H{"results": results})
}

// PurgeAccount forgets the data of a cloud account that is no longer configured.
func (h *AttackSurfaceHandler) PurgeAccount(c *gin.Context) {
	id := c.Param("id")
	if err := h.service.PurgeAccount(id); err != nil {
		if errors.Is(err, attacksurface.ErrAccountInUse) {
			c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
			return
		}
		h.fail(c, "清除云账号数据失败", err)
		return
	}
	h.record(c, "purge_account", "清除云账号的资产暴露数据", "attack_surface_account", id, nil)
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (h *AttackSurfaceHandler) SavePolicy(c *gin.Context) {
	policy := attacksurface.DefaultPolicy()
	if err := c.ShouldBindJSON(&policy); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请求格式无效"})
		return
	}
	if _, err := policy.Normalize(); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	saved, next, err := h.service.SavePolicy(policy)
	if err != nil {
		h.fail(c, "保存扫描策略失败", err)
		return
	}
	h.record(c, "update_policy", "更新资产暴露扫描策略", "attack_surface_policy", "default", map[string]interface{}{
		"schedule_enabled": saved.ScheduleEnabled, "cron_expr": saved.CronExpr, "allow_targets": saved.AllowTargets, "exclude": saved.Exclude,
	})
	c.JSON(http.StatusOK, gin.H{"policy": saved, "next_run_at": next})
}

func (h *AttackSurfaceHandler) ListRuns(c *gin.Context) {
	runs, err := h.db.ListSurfaceRuns(50)
	if err != nil {
		h.fail(c, "加载扫描记录失败", err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"runs": runs})
}

func (h *AttackSurfaceHandler) StartRun(c *gin.Context) {
	var req struct {
		Mode string `json:"mode"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请求格式无效"})
		return
	}
	if req.Mode != attacksurface.ModeFull && req.Mode != attacksurface.ModeSync && req.Mode != attacksurface.ModeProbe {
		c.JSON(http.StatusBadRequest, gin.H{"error": "扫描模式无效"})
		return
	}
	user := ""
	if session, ok := security.CurrentSession(c); ok {
		user = session.Username
	}
	run, err := h.service.StartRun(req.Mode, "manual", user)
	if errors.Is(err, attacksurface.ErrRunActive) {
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		return
	}
	if err != nil {
		h.fail(c, "启动扫描失败", err)
		return
	}
	h.record(c, "start_run", "启动资产暴露扫描", "attack_surface_run", run.ID, map[string]interface{}{"mode": req.Mode})
	c.JSON(http.StatusAccepted, run)
}

func (h *AttackSurfaceHandler) CancelRun(c *gin.Context) {
	id := c.Param("id")
	if !h.service.CancelRun(id) {
		c.JSON(http.StatusConflict, gin.H{"error": "任务已结束"})
		return
	}
	h.record(c, "cancel_run", "取消资产暴露扫描", "attack_surface_run", id, nil)
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

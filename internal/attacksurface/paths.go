package attacksurface

import (
	"sort"
	"strings"

	"csai/internal/database"
)

const maxPaths = 2000

type PathNode struct {
	Key    string `json:"key"`
	Type   string `json:"type"`
	Name   string `json:"name"`
	Detail string `json:"detail"`
}

// AttackPath runs from the internet to the last resource it reaches.
type AttackPath struct {
	ID            string     `json:"id"`
	Title         string     `json:"title"`
	Type          string     `json:"type"` // finding category, or public_exposure
	Severity      string     `json:"severity"`
	Provider      string     `json:"provider"`
	ExposureCount int        `json:"exposure_count"`
	Nodes         []PathNode `json:"nodes"`
}

var severityRank = map[string]int{"info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}

type pathGraph struct {
	nodes  map[string]*database.SurfaceResource // account|key
	next   map[string][]string
	byAddr map[string]string // ip:… and domain:… to account|key
}

func isAlias(key string) bool {
	return strings.HasPrefix(key, "ip:") || strings.HasPrefix(key, "domain:") || strings.HasPrefix(key, "private:")
}

func nodeID(account, key string) string { return account + "|" + key }

func newPathGraph(resources []database.SurfaceResource, edges []database.SurfaceEdge) *pathGraph {
	g := &pathGraph{nodes: map[string]*database.SurfaceResource{}, next: map[string][]string{}, byAddr: map[string]string{}}
	for i := range resources {
		r := &resources[i]
		id := nodeID(r.AccountID, r.Key)
		g.nodes[id] = r
		for _, ip := range r.PublicIPs {
			if _, taken := g.byAddr["ip:"+ip]; !taken || r.Type == "eip" {
				g.byAddr["ip:"+ip] = id
			}
		}
		if r.Domain != "" && r.Type != "dns" {
			g.byAddr["domain:"+r.Domain] = id
		}
	}
	for _, e := range edges {
		from := nodeID(e.AccountID, e.From)
		g.next[from] = append(g.next[from], nodeID(e.AccountID, e.To))
	}
	return g
}

// follow resolves alias nodes, which only exist to join two APIs, to resources.
func (g *pathGraph) follow(id string, depth int) []string {
	_, key, _ := strings.Cut(id, "|")
	if !isAlias(key) {
		return []string{id}
	}
	if target, ok := g.byAddr[key]; ok {
		return []string{target}
	}
	if depth > 3 {
		return nil
	}
	out := []string{}
	for _, n := range g.next[id] {
		out = append(out, g.follow(n, depth+1)...)
	}
	return out
}

func (g *pathGraph) children(id string) []string {
	seen, out := map[string]bool{id: true}, []string{}
	for _, n := range g.next[id] {
		for _, target := range g.follow(n, 0) {
			if !seen[target] {
				seen[target] = true
				out = append(out, target)
			}
		}
	}
	sort.Strings(out)
	return out
}

func (g *pathGraph) describe(id string) PathNode {
	if r := g.nodes[id]; r != nil {
		return PathNode{Key: r.Key, Type: r.Type, Name: firstNonEmpty(r.Name, r.ID), Detail: strings.Join(append(append([]string{}, r.PublicIPs...), r.Region), " · ")}
	}
	_, key, _ := strings.Cut(id, "|")
	kind, name, _ := strings.Cut(key, ":")
	return PathNode{Key: key, Type: kind, Name: name}
}

// BuildPaths ranks every way in. Exposures attach by resource, or by the public
// address of the entry for findings made from outside.
func BuildPaths(resources []database.SurfaceResource, edges []database.SurfaceEdge, exposures []*database.Exposure) []AttackPath {
	g := newPathGraph(withoutCovered(resources), edges)
	byNode, byTarget := map[string][]*database.Exposure{}, map[string][]*database.Exposure{}
	for _, e := range exposures {
		if e.Status != database.ExposureOpen && e.Status != database.ExposureTracked {
			continue
		}
		if e.Source == database.ExposureSourceProbe {
			byTarget[strings.ToLower(e.Target)] = append(byTarget[strings.ToLower(e.Target)], e)
		} else {
			byNode[nodeID(e.AccountID, e.ResourceKey)] = append(byNode[nodeID(e.AccountID, e.ResourceKey)], e)
		}
	}
	entries := []string{}
	for id, r := range g.nodes {
		if len(r.PublicIPs) == 0 && r.Domain == "" {
			continue
		}
		// A name is only its own way in when the name itself has a problem.
		if r.Type == "dns" && len(byTarget[r.Domain]) == 0 {
			continue
		}
		entries = append(entries, id)
	}
	sort.Strings(entries)
	out := []AttackPath{}
	for _, entry := range entries {
		g.walk(entry, func(chain []string) {
			path := AttackPath{ID: strings.Join(chain, ">"), Severity: "info", Type: "public_exposure", Title: "资产存在公网暴露", Provider: g.nodes[entry].Provider}
			hits := []*database.Exposure{}
			for _, id := range chain {
				path.Nodes = append(path.Nodes, g.describe(id))
				hits = append(hits, byNode[id]...)
				if r := g.nodes[id]; r != nil {
					for _, ip := range r.PublicIPs {
						hits = append(hits, byTarget[ip]...)
					}
					hits = append(hits, byTarget[r.Domain]...)
				}
			}
			path.ExposureCount = len(hits)
			for _, e := range hits {
				if severityRank[e.Severity] > severityRank[path.Severity] {
					path.Severity, path.Type, path.Title = e.Severity, e.Category, e.Title
				}
			}
			out = append(out, path)
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := severityRank[out[i].Severity], severityRank[out[j].Severity]
		if a != b {
			return a > b
		}
		if out[i].ExposureCount != out[j].ExposureCount {
			return out[i].ExposureCount > out[j].ExposureCount
		}
		return len(out[i].Nodes) > len(out[j].Nodes)
	})
	if len(out) > maxPaths {
		out = out[:maxPaths]
	}
	return out
}

// walk emits one chain per reachable leaf, without following cycles.
func (g *pathGraph) walk(entry string, emit func([]string)) {
	var visit func(chain []string)
	visit = func(chain []string) {
		last, advanced := chain[len(chain)-1], false
		if len(chain) < 8 {
			for _, next := range g.children(last) {
				cycle := false
				for _, seen := range chain {
					cycle = cycle || seen == next
				}
				if !cycle {
					advanced = true
					visit(append(append([]string{}, chain...), next))
				}
			}
		}
		if !advanced {
			emit(chain)
		}
	}
	visit([]string{entry})
}

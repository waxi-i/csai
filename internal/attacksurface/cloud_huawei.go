package attacksurface

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"csai/internal/database"
)

func (c *cloudClient) huawei(ctx context.Context, host, path string, query url.Values, out any) error {
	body, _, err := c.send(ctx, func() (*http.Request, error) {
		req, err := http.NewRequest(http.MethodGet, "https://"+host+path, nil)
		if err != nil {
			return nil, err
		}
		req.URL.RawQuery = query.Encode()
		req.Header.Set("Content-Type", "application/json")
		signHuawei(req, c.account, c.now())
		return req, nil
	})
	if err != nil {
		return err
	}
	return json.Unmarshal(body, out)
}

// huaweiMarkers follows marker pagination; read returns the row count and last ID.
func huaweiMarkers(limit int, read func(url.Values) (int, string, error)) error {
	q := url.Values{"limit": {strconv.Itoa(limit)}}
	for page := 0; page < cloudMaxPages; page++ {
		n, last, err := read(q)
		if err != nil {
			return err
		}
		if n < limit || last == "" {
			return nil
		}
		q.Set("marker", last)
	}
	return fmt.Errorf("分页超过上限")
}

func collectHuawei(ctx context.Context, c *cloudClient) error {
	var projects struct {
		Projects []struct {
			ID      string `json:"id"`
			Name    string `json:"name"`
			Enabled bool   `json:"enabled"`
		} `json:"projects"`
	}
	if err := c.huawei(ctx, "iam.myhuaweicloud.com", "/v3/projects", nil, &projects); err != nil {
		return err
	}
	wanted := map[string]bool{}
	for _, r := range c.account.Regions {
		wanted[r] = true
	}
	jobs := []func(){
		func() { c.scope(ctx, "global", "dns", func(b *batch) error { return huaweiDNS(ctx, b) }) },
		func() { c.scope(ctx, "global", "obs", func(b *batch) error { return huaweiOBS(ctx, b) }) },
	}
	for _, p := range projects.Projects {
		// The project is named after its region; sub-projects are region_name.
		region, sub, _ := strings.Cut(p.Name, "_")
		if !p.Enabled || !regionPattern.MatchString(region) || strings.EqualFold(p.Name, "MOS") || (len(wanted) > 0 && !wanted[region]) {
			continue
		}
		for service, read := range map[string]func(context.Context, *batch, string) error{
			"eip": huaweiEIP, "ecs": huaweiECS, "elb": huaweiELB, "rds": huaweiRDS,
		} {
			name := service
			if sub != "" {
				name += "@" + sub
			}
			jobs = append(jobs, func() { c.scope(ctx, region, name, func(b *batch) error { return read(ctx, b, p.ID) }) })
		}
	}
	parallel(jobs)
	return nil
}

func (b *batch) huaweiHost(service string) string {
	return service + "." + b.region + ".myhuaweicloud.com"
}

func huaweiEIP(ctx context.Context, b *batch, project string) error {
	return huaweiMarkers(500, func(q url.Values) (int, string, error) {
		var out struct {
			Items []struct {
				ID           string `json:"id"`
				Address      string `json:"public_ip_address"`
				Alias        string `json:"alias"`
				InstanceType string `json:"associate_instance_type"`
				InstanceID   string `json:"associate_instance_id"`
				VNIC         struct {
					DeviceID    string `json:"device_id"`
					DeviceOwner string `json:"device_owner"`
				} `json:"vnic"`
			} `json:"publicips"`
		}
		if err := b.c.huawei(ctx, b.huaweiHost("vpc"), "/v3/"+project+"/eip/publicips", q, &out); err != nil {
			return 0, "", err
		}
		last := ""
		for _, e := range out.Items {
			last = e.ID
			from := resourceKey("eip", e.ID)
			b.add(database.SurfaceResource{Type: "eip", ID: e.ID, Name: firstNonEmpty(e.Alias, e.Address), PublicIPs: []string{e.Address}})
			switch {
			case strings.HasPrefix(e.VNIC.DeviceOwner, "compute:"):
				b.link(from, resourceKey("ecs", e.VNIC.DeviceID))
			case strings.HasPrefix(e.InstanceType, "ELB"):
				b.link(from, resourceKey("elb", e.InstanceID))
			case e.InstanceType == "NATGW":
				b.link(from, resourceKey("nat", e.InstanceID))
			default:
				b.link(from, resourceKey("instance", e.InstanceID))
			}
		}
		return len(out.Items), last, nil
	})
}

func huaweiECS(ctx context.Context, b *batch, project string) error {
	type server struct {
		ID        string `json:"id"`
		Name      string `json:"name"`
		Addresses map[string][]struct {
			Addr string `json:"addr"`
			Type string `json:"OS-EXT-IPS:type"`
		} `json:"addresses"`
		Groups []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"security_groups"`
	}
	exposed, ips := []server{}, map[string][]string{}
	const limit = 100
	for page := 1; ; page++ {
		if page > cloudMaxPages {
			return fmt.Errorf("分页超过上限")
		}
		var out struct {
			Servers []server `json:"servers"`
		}
		// offset is a page number in this API.
		q := url.Values{"limit": {strconv.Itoa(limit)}, "offset": {strconv.Itoa(page)}}
		if err := b.c.huawei(ctx, b.huaweiHost("ecs"), "/v1/"+project+"/cloudservers/detail", q, &out); err != nil {
			return err
		}
		for _, s := range out.Servers {
			// Floating addresses belong to the EIP resource; the server is linked from it.
			b.add(database.SurfaceResource{Type: "ecs", ID: s.ID, Name: s.Name})
			for _, list := range s.Addresses {
				for _, a := range list {
					if a.Type == "floating" {
						ips[s.ID] = append(ips[s.ID], a.Addr)
					} else {
						b.link("private:"+b.region+":"+a.Addr, resourceKey("ecs", s.ID))
					}
				}
			}
			if len(ips[s.ID]) > 0 {
				exposed = append(exposed, s)
			}
		}
		if len(out.Servers) < limit {
			break
		}
	}
	if len(exposed) == 0 {
		return nil
	}
	groups := map[string][]ingressRule{}
	err := huaweiMarkers(100, func(q url.Values) (int, string, error) {
		var out struct {
			Groups []struct {
				ID    string `json:"id"`
				Name  string `json:"name"`
				Rules []struct {
					Direction string `json:"direction"`
					Ethertype string `json:"ethertype"`
					Protocol  string `json:"protocol"`
					Min       int    `json:"port_range_min"`
					Max       int    `json:"port_range_max"`
					CIDR      string `json:"remote_ip_prefix"`
					GroupID   string `json:"remote_group_id"`
					AddressID string `json:"remote_address_group_id"`
				} `json:"security_group_rules"`
			} `json:"security_groups"`
		}
		if err := b.c.huawei(ctx, b.huaweiHost("vpc"), "/v1/"+project+"/security-groups", q, &out); err != nil {
			return 0, "", err
		}
		last := ""
		for _, g := range out.Groups {
			last = g.ID
			for _, r := range g.Rules {
				if r.Direction != "ingress" || r.GroupID != "" || r.AddressID != "" {
					continue
				}
				if r.CIDR == "" {
					r.CIDR = "0.0.0.0/0" // no source restriction at all
				}
				if r.Min == 0 && r.Max == 0 {
					r.Min, r.Max = 1, 65535
				}
				groups[g.ID] = append(groups[g.ID], ingressRule{g.Name, r.Protocol, r.Min, r.Max, r.CIDR})
			}
		}
		return len(out.Groups), last, nil
	})
	if err != nil {
		return err
	}
	for _, s := range exposed {
		rules := []ingressRule{}
		for _, g := range s.Groups {
			rules = append(rules, groups[g.ID]...)
		}
		b.ingressFinding("ecs", s.ID, s.Name, ips[s.ID], rules)
	}
	return nil
}

func huaweiELB(ctx context.Context, b *batch, project string) error {
	host, base := b.huaweiHost("elb"), "/v3/"+project+"/elb/"
	type ref struct {
		ID string `json:"id"`
	}
	ports, pools := map[string][]int{}, map[string][]string{}
	err := huaweiMarkers(500, func(q url.Values) (int, string, error) {
		var out struct {
			Items []struct {
				ID            string `json:"id"`
				Port          int    `json:"protocol_port"`
				LoadBalancers []ref  `json:"loadbalancers"`
			} `json:"listeners"`
		}
		if err := b.c.huawei(ctx, host, base+"listeners", q, &out); err != nil {
			return 0, "", err
		}
		last := ""
		for _, l := range out.Items {
			last = l.ID
			for _, lb := range l.LoadBalancers {
				ports[lb.ID] = append(ports[lb.ID], l.Port)
			}
		}
		return len(out.Items), last, nil
	})
	if err != nil {
		return err
	}
	err = huaweiMarkers(500, func(q url.Values) (int, string, error) {
		var out struct {
			Items []struct {
				ID            string `json:"id"`
				LoadBalancers []ref  `json:"loadbalancers"`
			} `json:"pools"`
		}
		if err := b.c.huawei(ctx, host, base+"pools", q, &out); err != nil {
			return 0, "", err
		}
		last := ""
		for _, p := range out.Items {
			last = p.ID
			for _, lb := range p.LoadBalancers {
				pools[lb.ID] = append(pools[lb.ID], p.ID)
			}
		}
		return len(out.Items), last, nil
	})
	if err != nil {
		return err
	}
	return huaweiMarkers(500, func(q url.Values) (int, string, error) {
		var out struct {
			Items []struct {
				ID   string `json:"id"`
				Name string `json:"name"`
				EIPs []struct {
					Address string `json:"eip_address"`
				} `json:"eips"`
			} `json:"loadbalancers"`
		}
		if err := b.c.huawei(ctx, host, base+"loadbalancers", q, &out); err != nil {
			return 0, "", err
		}
		last := ""
		for _, lb := range out.Items {
			last = lb.ID
			r := database.SurfaceResource{Type: "elb", ID: lb.ID, Name: lb.Name, Ports: ports[lb.ID]}
			for _, e := range lb.EIPs {
				r.PublicIPs = append(r.PublicIPs, e.Address)
			}
			b.add(r)
			for _, pool := range pools[lb.ID] {
				err := huaweiMarkers(500, func(q url.Values) (int, string, error) {
					var out struct {
						Items []struct {
							ID      string `json:"id"`
							Address string `json:"address"`
						} `json:"members"`
					}
					if err := b.c.huawei(ctx, host, base+"pools/"+pool+"/members", q, &out); err != nil {
						return 0, "", err
					}
					last := ""
					for _, m := range out.Items {
						last = m.ID
						b.link(resourceKey("elb", lb.ID), "private:"+b.region+":"+m.Address)
					}
					return len(out.Items), last, nil
				})
				if err != nil {
					return 0, "", err
				}
			}
		}
		return len(out.Items), last, nil
	})
}

func huaweiRDS(ctx context.Context, b *batch, project string) error {
	const limit = 100
	for page := 0; page < cloudMaxPages; page++ {
		var out struct {
			Items []struct {
				ID        string   `json:"id"`
				Name      string   `json:"name"`
				PublicIPs []string `json:"public_ips"`
				Port      int      `json:"port"`
				Datastore struct {
					Type string `json:"type"`
				} `json:"datastore"`
			} `json:"instances"`
		}
		q := url.Values{"limit": {strconv.Itoa(limit)}, "offset": {strconv.Itoa(page * limit)}}
		if err := b.c.huawei(ctx, b.huaweiHost("rds"), "/v3/"+project+"/instances", q, &out); err != nil {
			return err
		}
		for _, d := range out.Items {
			ips := publicIPs(d.PublicIPs)
			b.add(database.SurfaceResource{Type: "rds", ID: d.ID, Name: d.Name, PublicIPs: ips, Ports: []int{d.Port}})
			for _, ip := range ips {
				b.databaseFinding(d.ID, d.Name, d.Datastore.Type, ip, d.Port, false)
			}
		}
		if len(out.Items) < limit {
			return nil
		}
	}
	return fmt.Errorf("分页超过上限")
}

func huaweiDNS(ctx context.Context, b *batch) error {
	return huaweiMarkers(500, func(q url.Values) (int, string, error) {
		var out struct {
			Items []struct {
				ID      string   `json:"id"`
				Name    string   `json:"name"`
				Type    string   `json:"type"`
				Status  string   `json:"status"`
				Records []string `json:"records"`
			} `json:"recordsets"`
		}
		if err := b.c.huawei(ctx, "dns.myhuaweicloud.com", "/v2/recordsets", q, &out); err != nil {
			return 0, "", err
		}
		last := ""
		for _, r := range out.Items {
			last = r.ID
			if r.Status != "DISABLE" {
				b.dnsRecord(r.Name, r.Type, r.Records)
			}
		}
		return len(out.Items), last, nil
	})
}

// huaweiOBS uses the S3-compatible V4 signature that OBS accepts.
func huaweiOBS(ctx context.Context, b *batch) error {
	get := func(region, host, query string, out any) error {
		body, _, err := b.c.send(ctx, func() (*http.Request, error) {
			req, err := http.NewRequest(http.MethodGet, "https://"+host+"/"+query, nil)
			if err == nil {
				signAWS(req, b.c.account, region, "s3", b.c.now())
			}
			return req, err
		})
		if err != nil {
			return err
		}
		return xml.Unmarshal(body, out)
	}
	var list struct {
		Buckets []struct {
			Name     string `xml:"Name"`
			Location string `xml:"Location"`
		} `xml:"Buckets>Bucket"`
	}
	if err := get("cn-north-4", "obs.cn-north-4.myhuaweicloud.com", "", &list); err != nil {
		return err
	}
	for _, bucket := range list.Buckets {
		region := bucket.Location
		if region == "" {
			var text string
			if err := get("cn-north-4", bucket.Name+".obs.cn-north-4.myhuaweicloud.com", "?location=", &text); err != nil {
				b.warn(fmt.Errorf("读取桶 %s 的区域失败: %w", bucket.Name, err))
				continue
			}
			region = strings.TrimSpace(text)
		}
		host := bucket.Name + ".obs." + region + ".myhuaweicloud.com"
		var acl s3ACL
		if err := get(region, host, "?acl=", &acl); err != nil {
			b.warn(fmt.Errorf("读取桶 %s 的 ACL 失败: %w", bucket.Name, err))
			continue
		}
		readable, writable := acl.public()
		r := database.SurfaceResource{Type: "bucket", ID: bucket.Name, Name: bucket.Name, Region: region}
		if readable || writable {
			r.Domain = host
		}
		b.add(r)
		b.bucketFinding(bucket.Name, bucket.Name, region, host, readable, writable, "桶 ACL 授权给所有人")
	}
	return nil
}

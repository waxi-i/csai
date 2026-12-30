package attacksurface

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"csai/internal/database"
)

func (c *cloudClient) ucloud(ctx context.Context, action string, params map[string]string, out any) error {
	body, _, err := c.send(ctx, func() (*http.Request, error) {
		q := url.Values{"Action": {action}, "PublicKey": {c.account.AccessKeyID}}
		if c.account.SessionToken != "" {
			q.Set("SecurityToken", c.account.SessionToken)
		}
		for k, v := range params {
			if v != "" {
				q.Set(k, v)
			}
		}
		q.Set("Signature", signUCloud(q, c.account.AccessKeySecret))
		return http.NewRequest(http.MethodGet, "https://api.ucloud.cn/?"+q.Encode(), nil)
	})
	if err != nil {
		return fmt.Errorf("%s: %w", action, err)
	}
	// Business errors come back as HTTP 200 with a non-zero RetCode.
	var status struct {
		RetCode int
		Message string
	}
	if err := json.Unmarshal(body, &status); err != nil {
		return err
	}
	if status.RetCode != 0 {
		return fmt.Errorf("%s: %w", action, &cloudError{Status: 200, Code: "RetCode " + strconv.Itoa(status.RetCode), Message: status.Message})
	}
	return json.Unmarshal(body, out)
}

func collectUCloud(ctx context.Context, c *cloudClient) error {
	regions := c.account.Regions
	if len(regions) == 0 {
		var out struct {
			Regions []struct{ Region string }
		}
		if err := c.ucloud(ctx, "GetRegion", nil, &out); err != nil {
			return err
		}
		seen := map[string]bool{}
		for _, r := range out.Regions { // one row per zone
			if !seen[r.Region] {
				seen[r.Region] = true
				regions = append(regions, r.Region)
			}
		}
	}
	var projects struct {
		ProjectSet []struct{ ProjectId, ProjectName string }
	}
	if err := c.ucloud(ctx, "GetProjectList", nil, &projects); err != nil {
		return err
	}
	jobs := []func(){}
	for _, project := range projects.ProjectSet {
		for _, region := range regions {
			for service, read := range map[string]func(context.Context, *batch, string) error{
				"eip": ucloudEIP, "uhost": ucloudHost, "ulb": ucloudULB, "ufile": ucloudFile,
			} {
				jobs = append(jobs, func() {
					c.scope(ctx, region, service+"@"+project.ProjectId, func(b *batch) error { return read(ctx, b, project.ProjectId) })
				})
			}
		}
	}
	parallel(jobs)
	return nil
}

func (b *batch) ucloudPages(ctx context.Context, action, project string, extra map[string]string, out func() any, count func() int) error {
	const limit = 100
	for page := 0; page < cloudMaxPages; page++ {
		params := map[string]string{"Region": b.region, "ProjectId": project, "Limit": strconv.Itoa(limit), "Offset": strconv.Itoa(page * limit)}
		for k, v := range extra {
			params[k] = v
		}
		if err := b.c.ucloud(ctx, action, params, out()); err != nil {
			return err
		}
		if count() < limit {
			return nil
		}
	}
	return fmt.Errorf("分页超过上限")
}

func ucloudEIP(ctx context.Context, b *batch, project string) error {
	kinds := map[string]string{"uhost": "uhost", "ulb": "ulb", "natgw": "nat", "udb": "udb", "uphost": "uphost", "upm": "uphost"}
	type page struct {
		EIPSet []struct {
			EIPId, Name string
			EIPAddr     []struct{ IP string }
			Resource    struct{ ResourceID, ResourceType string }
		}
	}
	var out page
	return b.ucloudPages(ctx, "DescribeEIP", project, nil, func() any { out = page{}; return &out }, func() int {
		for _, e := range out.EIPSet {
			ips := []string{}
			for _, a := range e.EIPAddr {
				ips = append(ips, a.IP)
			}
			name := e.Name
			if name == "" && len(ips) > 0 {
				name = ips[0]
			}
			b.add(database.SurfaceResource{Type: "eip", ID: e.EIPId, Name: name, PublicIPs: ips})
			b.link(resourceKey("eip", e.EIPId), resourceKey(firstNonEmpty(kinds[strings.ToLower(e.Resource.ResourceType)], "instance"), e.Resource.ResourceID))
		}
		return len(out.EIPSet)
	})
}

func ucloudHost(ctx context.Context, b *batch, project string) error {
	type host struct {
		UHostId, Name string
		IPSet         []struct{ IP, Type string }
	}
	type page struct{ UHostSet []host }
	var out page
	exposed := map[string]host{}
	err := b.ucloudPages(ctx, "DescribeUHostInstance", project, nil, func() any { out = page{}; return &out }, func() int {
		for _, h := range out.UHostSet {
			// Public addresses are EIPs and are linked from the EIP resource.
			b.add(database.SurfaceResource{Type: "uhost", ID: h.UHostId, Name: h.Name})
			for _, ip := range h.IPSet {
				if len(publicIPs([]string{ip.IP})) > 0 {
					exposed[h.UHostId] = h
				}
			}
		}
		return len(out.UHostSet)
	})
	if err != nil || len(exposed) == 0 {
		return err
	}
	type rule struct{ DstPort, ProtocolType, RuleAction, SrcIP string }
	type firewalls struct {
		DataSet []struct {
			FWId, Name string
			Rule       []rule
		}
	}
	var fw firewalls
	groups, names := map[string][]ingressRule{}, map[string]string{}
	err = b.ucloudPages(ctx, "DescribeFirewall", project, nil, func() any { fw = firewalls{}; return &fw }, func() int {
		for _, f := range fw.DataSet {
			names[f.FWId] = f.Name
			for _, r := range f.Rule {
				if !strings.EqualFold(r.RuleAction, "accept") {
					continue
				}
				from, to := parsePortRange(r.DstPort)
				groups[f.FWId] = append(groups[f.FWId], ingressRule{f.Name, r.ProtocolType, from, to, r.SrcIP})
			}
		}
		return len(fw.DataSet)
	})
	if err != nil {
		return err
	}
	type bindings struct {
		ResourceSet []struct{ ResourceID string }
	}
	for id := range names {
		var bound bindings
		err := b.ucloudPages(ctx, "DescribeFirewallResource", project, map[string]string{"FWId": id}, func() any { bound = bindings{}; return &bound }, func() int {
			for _, r := range bound.ResourceSet {
				h, ok := exposed[r.ResourceID]
				if !ok {
					continue
				}
				ips := []string{}
				for _, ip := range h.IPSet {
					ips = append(ips, ip.IP)
				}
				b.ingressFinding("uhost", h.UHostId, h.Name, ips, groups[id])
			}
			return len(bound.ResourceSet)
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func ucloudULB(ctx context.Context, b *batch, project string) error {
	type page struct {
		DataSet []struct {
			ULBId, Name string
			IPSet       []struct{ EIP string }
			VServerSet  []struct {
				FrontendPort int
				BackendSet   []struct{ ResourceId string }
			}
		}
	}
	var out page
	return b.ucloudPages(ctx, "DescribeULB", project, nil, func() any { out = page{}; return &out }, func() int {
		for _, lb := range out.DataSet {
			r := database.SurfaceResource{Type: "ulb", ID: lb.ULBId, Name: lb.Name}
			for _, ip := range lb.IPSet {
				r.PublicIPs = append(r.PublicIPs, ip.EIP)
			}
			for _, v := range lb.VServerSet {
				r.Ports = append(r.Ports, v.FrontendPort)
				for _, s := range v.BackendSet {
					b.link(resourceKey("ulb", lb.ULBId), resourceKey("uhost", s.ResourceId))
				}
			}
			b.add(r)
		}
		return len(out.DataSet)
	})
}

func ucloudFile(ctx context.Context, b *batch, project string) error {
	type page struct {
		DataSet []struct {
			BucketName, Type, Region string
			Domain                   struct{ Src []string }
		}
	}
	var out page
	return b.ucloudPages(ctx, "DescribeBucket", project, nil, func() any { out = page{}; return &out }, func() int {
		for _, bucket := range out.DataSet {
			if bucket.Region != "" && bucket.Region != b.region {
				continue
			}
			public := bucket.Type == "public"
			r := database.SurfaceResource{Type: "bucket", ID: bucket.BucketName, Name: bucket.BucketName}
			domain := ""
			if len(bucket.Domain.Src) > 0 {
				domain = strings.ToLower(bucket.Domain.Src[0])
			}
			if public {
				r.Domain = domain
			}
			b.add(r)
			b.bucketFinding(bucket.BucketName, bucket.BucketName, b.region, domain, public, false, "空间类型为 public")
		}
		return len(out.DataSet)
	})
}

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

	"github.com/google/uuid"
)

func (c *cloudClient) aliyun(ctx context.Context, host, version, action string, params map[string]string, out any) error {
	body, _, err := c.send(ctx, func() (*http.Request, error) {
		q := url.Values{
			"Format": {"JSON"}, "Version": {version}, "Action": {action}, "AccessKeyId": {c.account.AccessKeyID},
			"SignatureMethod": {"HMAC-SHA1"}, "SignatureVersion": {"1.0"}, "SignatureNonce": {uuid.NewString()},
			"Timestamp": {c.now().UTC().Format("2006-01-02T15:04:05Z")},
		}
		if c.account.SessionToken != "" {
			q.Set("SecurityToken", c.account.SessionToken)
		}
		for k, v := range params {
			q.Set(k, v)
		}
		q.Set("Signature", signAliyunRPC(http.MethodGet, q, c.account.AccessKeySecret))
		return http.NewRequest(http.MethodGet, "https://"+host+"/?"+canonicalQuery(q), nil)
	})
	if err != nil {
		return fmt.Errorf("%s: %w", action, err)
	}
	return json.Unmarshal(body, out)
}

// aliyunPages drives PageNumber pagination. read returns how many rows it got.
func aliyunPages(size int, read func(page map[string]string) (int, error)) error {
	for page := 1; page <= cloudMaxPages; page++ {
		n, err := read(map[string]string{"PageNumber": strconv.Itoa(page), "PageSize": strconv.Itoa(size)})
		if err != nil {
			return err
		}
		if n < size {
			return nil
		}
	}
	return fmt.Errorf("分页超过上限")
}

func aliyunTokens(params map[string]string, read func(map[string]string) (string, error)) error {
	for page := 0; page < cloudMaxPages; page++ {
		next, err := read(params)
		if err != nil {
			return err
		}
		if next == "" {
			return nil
		}
		params["NextToken"] = next
	}
	return fmt.Errorf("分页超过上限")
}

func withParams(base map[string]string, kv ...string) map[string]string {
	for i := 0; i+1 < len(kv); i += 2 {
		base[kv[i]] = kv[i+1]
	}
	return base
}

func collectAliyun(ctx context.Context, c *cloudClient) error {
	regions := c.account.Regions
	if len(regions) == 0 {
		var out struct {
			Regions struct {
				Region []struct{ RegionId string }
			}
		}
		if err := c.aliyun(ctx, "ecs.aliyuncs.com", "2014-05-26", "DescribeRegions", nil, &out); err != nil {
			return err
		}
		for _, r := range out.Regions.Region {
			regions = append(regions, r.RegionId)
		}
	}
	jobs := []func(){
		func() { c.scope(ctx, "global", "dns", func(b *batch) error { return aliyunDNS(ctx, b) }) },
		func() { c.scope(ctx, "global", "oss", func(b *batch) error { return aliyunOSS(ctx, b) }) },
	}
	for _, region := range regions {
		for service, read := range map[string]func(context.Context, *batch) error{
			"eip": aliyunEIP, "ecs": aliyunECS, "clb": aliyunCLB, "alb": aliyunALB, "nlb": aliyunNLB, "rds": aliyunRDS,
		} {
			jobs = append(jobs, func() { c.scope(ctx, region, service, func(b *batch) error { return read(ctx, b) }) })
		}
	}
	parallel(jobs)
	return nil
}

func aliyunEIP(ctx context.Context, b *batch) error {
	kinds := map[string]string{
		"EcsInstance": "ecs", "SlbInstance": "clb", "AlbInstance": "alb", "NlbInstance": "nlb", "Nat": "nat", "NetworkInterface": "eni", "HaVip": "havip",
	}
	return aliyunPages(100, func(p map[string]string) (int, error) {
		var out struct {
			EipAddresses struct {
				EipAddress []struct{ AllocationId, IpAddress, Name, InstanceId, InstanceType string }
			}
		}
		if err := b.c.aliyun(ctx, "vpc."+b.region+".aliyuncs.com", "2016-04-28", "DescribeEipAddresses", withParams(p, "RegionId", b.region), &out); err != nil {
			return 0, err
		}
		for _, e := range out.EipAddresses.EipAddress {
			b.add(database.SurfaceResource{Type: "eip", ID: e.AllocationId, Name: firstNonEmpty(e.Name, e.IpAddress), PublicIPs: []string{e.IpAddress}})
			if e.InstanceId != "" {
				b.link(resourceKey("eip", e.AllocationId), resourceKey(firstNonEmpty(kinds[e.InstanceType], "instance"), e.InstanceId))
			}
		}
		return len(out.EipAddresses.EipAddress), nil
	})
}

func aliyunECS(ctx context.Context, b *batch) error {
	host := "ecs." + b.region + ".aliyuncs.com"
	type instance struct {
		id, name string
		ips      []string
		groups   []string
	}
	exposed := []instance{}
	err := aliyunPages(100, func(p map[string]string) (int, error) {
		var out struct {
			Instances struct {
				Instance []struct {
					InstanceId, InstanceName string
					PublicIpAddress          struct{ IpAddress []string }
					EipAddress               struct{ IpAddress string }
					SecurityGroupIds         struct{ SecurityGroupId []string }
				}
			}
		}
		if err := b.c.aliyun(ctx, host, "2014-05-26", "DescribeInstances", withParams(p, "RegionId", b.region), &out); err != nil {
			return 0, err
		}
		for _, i := range out.Instances.Instance {
			b.add(database.SurfaceResource{Type: "ecs", ID: i.InstanceId, Name: i.InstanceName, PublicIPs: i.PublicIpAddress.IpAddress})
			if ips := publicIPs(append(i.PublicIpAddress.IpAddress, i.EipAddress.IpAddress)); len(ips) > 0 {
				exposed = append(exposed, instance{i.InstanceId, i.InstanceName, ips, i.SecurityGroupIds.SecurityGroupId})
			}
		}
		return len(out.Instances.Instance), nil
	})
	if err != nil {
		return err
	}
	cache := map[string][]ingressRule{}
	for _, i := range exposed {
		rules := []ingressRule{}
		for _, group := range i.groups {
			if _, ok := cache[group]; !ok {
				loaded, err := aliyunIngress(ctx, b, host, group)
				if err != nil {
					return err
				}
				cache[group] = loaded
			}
			rules = append(rules, cache[group]...)
		}
		b.ingressFinding("ecs", i.id, i.name, i.ips, rules)
	}
	return nil
}

func aliyunIngress(ctx context.Context, b *batch, host, group string) ([]ingressRule, error) {
	rules := []ingressRule{}
	params := map[string]string{"RegionId": b.region, "SecurityGroupId": group, "Direction": "ingress", "MaxResults": "1000"}
	err := aliyunTokens(params, func(p map[string]string) (string, error) {
		var out struct {
			SecurityGroupName, NextToken string
			Permissions                  struct {
				Permission []struct{ IpProtocol, PortRange, SourceCidrIp, Ipv6SourceCidrIp, Policy string }
			}
		}
		if err := b.c.aliyun(ctx, host, "2014-05-26", "DescribeSecurityGroupAttribute", p, &out); err != nil {
			return "", err
		}
		for _, r := range out.Permissions.Permission {
			if !strings.EqualFold(r.Policy, "accept") {
				continue
			}
			from, to := parsePortRange(r.PortRange)
			rules = append(rules, ingressRule{firstNonEmpty(out.SecurityGroupName, group), r.IpProtocol, from, to, firstNonEmpty(r.SourceCidrIp, r.Ipv6SourceCidrIp)})
		}
		return out.NextToken, nil
	})
	return rules, err
}

// parsePortRange reads "22/22", "22-80", "22" and "-1/-1" (all ports).
func parsePortRange(text string) (int, int) {
	text = strings.TrimSpace(text)
	sep := "/"
	if !strings.Contains(text, "/") {
		sep = "-"
	}
	left, right, found := strings.Cut(text, sep)
	from, err := strconv.Atoi(left)
	if err != nil || from < 0 {
		return 1, 65535
	}
	if !found {
		return from, from
	}
	to, err := strconv.Atoi(right)
	if err != nil {
		return from, from
	}
	return from, to
}

func aliyunCLB(ctx context.Context, b *batch) error {
	host := "slb." + b.region + ".aliyuncs.com"
	return aliyunPages(100, func(p map[string]string) (int, error) {
		var list struct {
			LoadBalancers struct {
				LoadBalancer []struct{ LoadBalancerId, LoadBalancerName, Address, AddressType string }
			}
		}
		if err := b.c.aliyun(ctx, host, "2014-05-15", "DescribeLoadBalancers", withParams(p, "RegionId", b.region), &list); err != nil {
			return 0, err
		}
		for _, lb := range list.LoadBalancers.LoadBalancer {
			key := resourceKey("clb", lb.LoadBalancerId)
			params := map[string]string{"RegionId": b.region, "LoadBalancerId": lb.LoadBalancerId}
			var attr struct {
				ListenerPortsAndProtocol struct {
					ListenerPortAndProtocol []struct{ ListenerPort int }
				}
				BackendServers struct {
					BackendServer []struct{ ServerId string }
				}
			}
			if err := b.c.aliyun(ctx, host, "2014-05-15", "DescribeLoadBalancerAttribute", params, &attr); err != nil {
				return 0, err
			}
			r := database.SurfaceResource{Type: "clb", ID: lb.LoadBalancerId, Name: lb.LoadBalancerName}
			if lb.AddressType == "internet" {
				r.PublicIPs = []string{lb.Address}
			}
			for _, l := range attr.ListenerPortsAndProtocol.ListenerPortAndProtocol {
				r.Ports = append(r.Ports, l.ListenerPort)
			}
			b.add(r)
			for _, s := range attr.BackendServers.BackendServer {
				b.link(key, aliyunBackendKey(s.ServerId))
			}
			var groups struct {
				VServerGroups struct {
					VServerGroup []struct{ VServerGroupId string }
				}
			}
			if err := b.c.aliyun(ctx, host, "2014-05-15", "DescribeVServerGroups", params, &groups); err != nil {
				return 0, err
			}
			for _, g := range groups.VServerGroups.VServerGroup {
				var members struct {
					BackendServers struct {
						BackendServer []struct{ ServerId string }
					}
				}
				if err := b.c.aliyun(ctx, host, "2014-05-15", "DescribeVServerGroupAttribute",
					map[string]string{"RegionId": b.region, "VServerGroupId": g.VServerGroupId}, &members); err != nil {
					return 0, err
				}
				for _, s := range members.BackendServers.BackendServer {
					b.link(key, aliyunBackendKey(s.ServerId))
				}
			}
		}
		return len(list.LoadBalancers.LoadBalancer), nil
	})
}

func aliyunBackendKey(id string) string {
	if strings.HasPrefix(id, "eni-") {
		return resourceKey("eni", id)
	}
	return resourceKey("ecs", id)
}

func aliyunALB(ctx context.Context, b *batch) error {
	return aliyunL7(ctx, b, "alb", "alb."+b.region+".aliyuncs.com", "2020-06-16")
}

func aliyunNLB(ctx context.Context, b *batch) error {
	return aliyunL7(ctx, b, "nlb", "nlb."+b.region+".aliyuncs.com", "2022-04-30")
}

// aliyunL7 reads ALB and NLB, whose APIs share the same shape.
func aliyunL7(ctx context.Context, b *batch, kind, host, version string) error {
	return aliyunTokens(map[string]string{"RegionId": b.region, "MaxResults": "100"}, func(p map[string]string) (string, error) {
		var list struct {
			NextToken     string
			LoadBalancers []struct{ LoadBalancerId, LoadBalancerName, AddressType, DNSName string }
		}
		if err := b.c.aliyun(ctx, host, version, "ListLoadBalancers", p, &list); err != nil {
			return "", err
		}
		for _, lb := range list.LoadBalancers {
			r := database.SurfaceResource{Type: kind, ID: lb.LoadBalancerId, Name: lb.LoadBalancerName}
			if strings.EqualFold(lb.AddressType, "internet") {
				r.Domain = lb.DNSName
			}
			groups := map[string]bool{}
			err := aliyunTokens(map[string]string{"RegionId": b.region, "MaxResults": "100", "LoadBalancerIds.1": lb.LoadBalancerId}, func(p map[string]string) (string, error) {
				var out struct {
					NextToken string
					Listeners []struct {
						ListenerPort   int
						ServerGroupId  string
						DefaultActions []struct {
							ForwardGroupConfig struct {
								ServerGroupTuples []struct{ ServerGroupId string }
							}
						}
					}
				}
				if err := b.c.aliyun(ctx, host, version, "ListListeners", p, &out); err != nil {
					return "", err
				}
				for _, l := range out.Listeners {
					r.Ports = append(r.Ports, l.ListenerPort)
					if l.ServerGroupId != "" {
						groups[l.ServerGroupId] = true
					}
					for _, a := range l.DefaultActions {
						for _, t := range a.ForwardGroupConfig.ServerGroupTuples {
							groups[t.ServerGroupId] = true
						}
					}
				}
				return out.NextToken, nil
			})
			if err != nil {
				return "", err
			}
			b.add(r)
			for group := range groups {
				err := aliyunTokens(map[string]string{"RegionId": b.region, "MaxResults": "100", "ServerGroupId": group}, func(p map[string]string) (string, error) {
					var out struct {
						NextToken string
						Servers   []struct{ ServerId string }
					}
					if err := b.c.aliyun(ctx, host, version, "ListServerGroupServers", p, &out); err != nil {
						return "", err
					}
					for _, s := range out.Servers {
						b.link(resourceKey(kind, lb.LoadBalancerId), aliyunBackendKey(s.ServerId))
					}
					return out.NextToken, nil
				})
				if err != nil {
					return "", err
				}
			}
		}
		return list.NextToken, nil
	})
}

func aliyunRDS(ctx context.Context, b *batch) error {
	host := "rds." + b.region + ".aliyuncs.com"
	return aliyunPages(100, func(p map[string]string) (int, error) {
		var list struct {
			Items struct {
				DBInstance []struct{ DBInstanceId, DBInstanceDescription, Engine string }
			}
		}
		if err := b.c.aliyun(ctx, host, "2014-08-15", "DescribeDBInstances", withParams(p, "RegionId", b.region), &list); err != nil {
			return 0, err
		}
		for _, d := range list.Items.DBInstance {
			name := firstNonEmpty(d.DBInstanceDescription, d.DBInstanceId)
			params := map[string]string{"DBInstanceId": d.DBInstanceId}
			var netInfo struct {
				DBInstanceNetInfos struct {
					DBInstanceNetInfo []struct{ ConnectionString, IPAddress, IPType, Port string }
				}
			}
			if err := b.c.aliyun(ctx, host, "2014-08-15", "DescribeDBInstanceNetInfo", params, &netInfo); err != nil {
				return 0, err
			}
			r := database.SurfaceResource{Type: "rds", ID: d.DBInstanceId, Name: name}
			for _, n := range netInfo.DBInstanceNetInfos.DBInstanceNetInfo {
				if n.IPType != "Public" {
					continue
				}
				port, _ := strconv.Atoi(n.Port)
				r.Domain, r.PublicIPs, r.Ports = n.ConnectionString, append(r.PublicIPs, n.IPAddress), append(r.Ports, port)
				var white struct {
					Items struct {
						DBInstanceIPArray []struct{ SecurityIPList string }
					}
				}
				if err := b.c.aliyun(ctx, host, "2014-08-15", "DescribeDBInstanceIPArrayList", params, &white); err != nil {
					return 0, err
				}
				open := false
				for _, a := range white.Items.DBInstanceIPArray {
					for _, cidr := range strings.Split(a.SecurityIPList, ",") {
						open = open || openToWorld(cidr)
					}
				}
				b.databaseFinding(d.DBInstanceId, name, d.Engine, strings.ToLower(n.ConnectionString), port, open)
			}
			b.add(r)
		}
		return len(list.Items.DBInstance), nil
	})
}

func aliyunDNS(ctx context.Context, b *batch) error {
	const host, version = "alidns.aliyuncs.com", "2015-01-09"
	return aliyunPages(100, func(p map[string]string) (int, error) {
		var zones struct {
			Domains struct {
				Domain []struct{ DomainName string }
			}
		}
		if err := b.c.aliyun(ctx, host, version, "DescribeDomains", p, &zones); err != nil {
			return 0, err
		}
		for _, z := range zones.Domains.Domain {
			err := aliyunPages(500, func(p map[string]string) (int, error) {
				var out struct {
					DomainRecords struct {
						Record []struct{ RR, Type, Value, Status string }
					}
				}
				if err := b.c.aliyun(ctx, host, version, "DescribeDomainRecords", withParams(p, "DomainName", z.DomainName), &out); err != nil {
					return 0, err
				}
				for _, r := range out.DomainRecords.Record {
					if strings.EqualFold(r.Status, "disable") {
						continue
					}
					name := z.DomainName
					if r.RR != "@" {
						name = r.RR + "." + name
					}
					b.dnsRecord(name, r.Type, []string{r.Value})
				}
				return len(out.DomainRecords.Record), nil
			})
			if err != nil {
				return 0, err
			}
		}
		return len(zones.Domains.Domain), nil
	})
}

// dnsRecord stores a public name and points it at whatever it resolves to.
func (b *batch) dnsRecord(name, kind string, values []string) {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	kind = strings.ToUpper(kind)
	if (kind != "A" && kind != "CNAME") || strings.HasPrefix(name, "*") || !validDomain(name) {
		return
	}
	targets := []string{}
	for _, v := range values {
		v = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(v), "."))
		if kind == "A" && len(publicIPs([]string{v})) == 0 {
			continue // split-horizon record pointing at a private address
		}
		if kind == "A" {
			targets = append(targets, "ip:"+v)
		} else {
			targets = append(targets, "domain:"+v)
		}
	}
	if len(targets) == 0 {
		return
	}
	b.add(database.SurfaceResource{Type: "dns", ID: name, Name: name, Domain: name})
	for _, t := range targets {
		b.link(resourceKey("dns", name), t)
	}
}

func (c *cloudClient) oss(ctx context.Context, host, region, resource, query string, out any) error {
	body, _, err := c.send(ctx, func() (*http.Request, error) {
		req, err := http.NewRequest(http.MethodGet, "https://"+host+"/"+query, nil)
		if err == nil {
			signOSS(req, c.account, region, resource, c.now())
		}
		return req, err
	})
	if err != nil {
		return err
	}
	return xml.Unmarshal(body, out)
}

func aliyunOSS(ctx context.Context, b *batch) error {
	marker := ""
	for page := 0; page < cloudMaxPages; page++ {
		query := "?max-keys=1000"
		if marker != "" {
			query += "&marker=" + url.QueryEscape(marker)
		}
		var list struct {
			IsTruncated bool
			NextMarker  string
			Buckets     []struct{ Name, Location, ExtranetEndpoint string } `xml:"Buckets>Bucket"`
		}
		if err := b.c.oss(ctx, "oss-cn-hangzhou.aliyuncs.com", "cn-hangzhou", "/", query, &list); err != nil {
			return err
		}
		for _, bucket := range list.Buckets {
			region := strings.TrimPrefix(bucket.Location, "oss-")
			host := bucket.Name + "." + bucket.ExtranetEndpoint
			var acl struct {
				Grant string `xml:"AccessControlList>Grant"`
			}
			if err := b.c.oss(ctx, host, region, "/"+bucket.Name+"/", "?acl", &acl); err != nil {
				b.warn(fmt.Errorf("读取 %s 的 ACL 失败: %w", bucket.Name, err))
				continue
			}
			public := strings.HasPrefix(acl.Grant, "public-read")
			r := database.SurfaceResource{Type: "bucket", ID: bucket.Name, Name: bucket.Name, Region: region}
			if public {
				r.Domain = host
			}
			b.add(r)
			b.bucketFinding(bucket.Name, bucket.Name, region, host, public, acl.Grant == "public-read-write", "桶 ACL 为 "+acl.Grant)
		}
		if !list.IsTruncated || list.NextMarker == "" {
			return nil
		}
		marker = list.NextMarker
	}
	return fmt.Errorf("分页超过上限")
}

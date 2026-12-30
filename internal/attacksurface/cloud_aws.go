package attacksurface

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"csai/internal/database"
)

func awsDomain(region string) string {
	if strings.HasPrefix(region, "cn-") {
		return "amazonaws.com.cn"
	}
	return "amazonaws.com"
}

func (c *cloudClient) awsGet(ctx context.Context, service, region, rawURL string, out any) error {
	body, _, err := c.send(ctx, func() (*http.Request, error) {
		req, err := http.NewRequest(http.MethodGet, rawURL, nil)
		if err == nil {
			signAWS(req, c.account, region, service, c.now())
		}
		return req, err
	})
	if err != nil {
		return err
	}
	return xml.Unmarshal(body, out)
}

// awsQuery calls an EC2, ELB or RDS query API and follows its page token.
func (c *cloudClient) awsQuery(ctx context.Context, service, region, version, action string, params map[string]string, tokenParam string, read func(decode func(any) error) (string, error)) error {
	q := url.Values{"Action": {action}, "Version": {version}}
	for k, v := range params {
		q.Set(k, v)
	}
	for page := 0; page < cloudMaxPages; page++ {
		target := "https://" + service + "." + region + "." + awsDomain(region) + "/?" + q.Encode()
		next, err := read(func(out any) error { return c.awsGet(ctx, service, region, target, out) })
		if err != nil {
			return fmt.Errorf("%s: %w", action, err)
		}
		if next == "" {
			return nil
		}
		q.Set(tokenParam, next)
	}
	return fmt.Errorf("分页超过上限")
}

func collectAWS(ctx context.Context, c *cloudClient) error {
	regions := c.account.Regions
	if len(regions) == 0 {
		err := c.awsQuery(ctx, "ec2", "us-east-1", ec2Version, "DescribeRegions", nil, "", func(decode func(any) error) (string, error) {
			var out struct {
				Names []string `xml:"regionInfo>item>regionName"`
			}
			err := decode(&out)
			regions = out.Names
			return "", err
		})
		if err != nil {
			return err
		}
	}
	jobs := []func(){
		func() { c.scope(ctx, "global", "s3", func(b *batch) error { return awsS3(ctx, b, regions) }) },
	}
	if len(regions) == 0 || !strings.HasPrefix(regions[0], "cn-") {
		jobs = append(jobs, func() { c.scope(ctx, "global", "route53", func(b *batch) error { return awsRoute53(ctx, b) }) })
	}
	for _, region := range regions {
		for service, read := range map[string]func(context.Context, *batch) error{"ec2": awsEC2, "elb": awsELB, "rds": awsRDS} {
			jobs = append(jobs, func() { c.scope(ctx, region, service, func(b *batch) error { return read(ctx, b) }) })
		}
	}
	parallel(jobs)
	return nil
}

const (
	ec2Version = "2016-11-15"
	elbVersion = "2015-12-01"
	rdsVersion = "2014-10-31"
)

type awsTag struct {
	Key   string `xml:"key"`
	Value string `xml:"value"`
}

func awsName(tags []awsTag, fallback string) string {
	for _, t := range tags {
		if t.Key == "Name" && t.Value != "" {
			return t.Value
		}
	}
	return fallback
}

func awsEC2(ctx context.Context, b *batch) error {
	type instance struct {
		id, name string
		ips      []string
		groups   []string
	}
	exposed := []instance{}
	eips := map[string]bool{}
	err := b.c.awsQuery(ctx, "ec2", b.region, ec2Version, "DescribeAddresses", nil, "", func(decode func(any) error) (string, error) {
		var out struct {
			Items []struct {
				PublicIP   string   `xml:"publicIp"`
				Allocation string   `xml:"allocationId"`
				Instance   string   `xml:"instanceId"`
				ENI        string   `xml:"networkInterfaceId"`
				Tags       []awsTag `xml:"tagSet>item"`
			} `xml:"addressesSet>item"`
		}
		if err := decode(&out); err != nil {
			return "", err
		}
		for _, a := range out.Items {
			id := firstNonEmpty(a.Allocation, a.PublicIP)
			eips[a.PublicIP] = true
			b.add(database.SurfaceResource{Type: "eip", ID: id, Name: awsName(a.Tags, a.PublicIP), PublicIPs: []string{a.PublicIP}})
			if a.Instance != "" {
				b.link(resourceKey("eip", id), resourceKey("ec2", a.Instance))
			} else {
				b.link(resourceKey("eip", id), resourceKey("eni", a.ENI))
			}
		}
		return "", nil
	})
	if err != nil {
		return err
	}
	err = b.c.awsQuery(ctx, "ec2", b.region, ec2Version, "DescribeInstances", map[string]string{"MaxResults": "1000"}, "NextToken", func(decode func(any) error) (string, error) {
		var out struct {
			Next  string `xml:"nextToken"`
			Items []struct {
				ID       string   `xml:"instanceId"`
				PublicIP string   `xml:"ipAddress"`
				State    string   `xml:"instanceState>name"`
				Groups   []string `xml:"groupSet>item>groupId"`
				Tags     []awsTag `xml:"tagSet>item"`
			} `xml:"reservationSet>item>instancesSet>item"`
		}
		if err := decode(&out); err != nil {
			return "", err
		}
		for _, i := range out.Items {
			if i.State == "terminated" {
				continue
			}
			r := database.SurfaceResource{Type: "ec2", ID: i.ID, Name: awsName(i.Tags, i.ID)}
			if i.PublicIP != "" {
				if !eips[i.PublicIP] {
					r.PublicIPs = []string{i.PublicIP}
				}
				exposed = append(exposed, instance{i.ID, r.Name, []string{i.PublicIP}, i.Groups})
			}
			b.add(r)
		}
		return out.Next, nil
	})
	if err != nil {
		return err
	}
	// Interfaces reveal public addresses of managed services (load balancers, NAT).
	err = b.c.awsQuery(ctx, "ec2", b.region, ec2Version, "DescribeNetworkInterfaces", map[string]string{"MaxResults": "1000"}, "NextToken", func(decode func(any) error) (string, error) {
		var out struct {
			Next  string `xml:"nextToken"`
			Items []struct {
				ID          string `xml:"networkInterfaceId"`
				Description string `xml:"description"`
				PublicIP    string `xml:"association>publicIp"`
				Instance    string `xml:"attachment>instanceId"`
			} `xml:"networkInterfaceSet>item"`
		}
		if err := decode(&out); err != nil {
			return "", err
		}
		for _, n := range out.Items {
			if n.PublicIP == "" {
				continue
			}
			r := database.SurfaceResource{Type: "eni", ID: n.ID, Name: firstNonEmpty(n.Description, n.ID)}
			if n.Instance == "" && !eips[n.PublicIP] {
				r.PublicIPs = []string{n.PublicIP}
			}
			b.add(r)
			if n.Instance != "" {
				b.link(resourceKey("eni", n.ID), resourceKey("ec2", n.Instance))
			} else if lb, ok := strings.CutPrefix(n.Description, "ELB "); ok {
				b.link(resourceKey("eni", n.ID), resourceKey("elb", lb))
			}
		}
		return out.Next, nil
	})
	if err != nil {
		return err
	}
	if len(exposed) == 0 {
		return nil
	}
	groups := map[string][]ingressRule{}
	err = b.c.awsQuery(ctx, "ec2", b.region, ec2Version, "DescribeSecurityGroups", map[string]string{"MaxResults": "1000"}, "NextToken", func(decode func(any) error) (string, error) {
		var out struct {
			Next  string `xml:"nextToken"`
			Items []struct {
				ID    string `xml:"groupId"`
				Name  string `xml:"groupName"`
				Rules []struct {
					Protocol string   `xml:"ipProtocol"`
					From     int      `xml:"fromPort"`
					To       int      `xml:"toPort"`
					V4       []string `xml:"ipRanges>item>cidrIp"`
					V6       []string `xml:"ipv6Ranges>item>cidrIpv6"`
				} `xml:"ipPermissions>item"`
			} `xml:"securityGroupInfo>item"`
		}
		if err := decode(&out); err != nil {
			return "", err
		}
		for _, g := range out.Items {
			for _, r := range g.Rules {
				from, to := r.From, r.To
				if r.Protocol == "-1" {
					from, to = 1, 65535
				}
				for _, cidr := range append(r.V4, r.V6...) {
					groups[g.ID] = append(groups[g.ID], ingressRule{g.Name, r.Protocol, from, to, cidr})
				}
			}
		}
		return out.Next, nil
	})
	if err != nil {
		return err
	}
	for _, i := range exposed {
		rules := []ingressRule{}
		for _, g := range i.groups {
			rules = append(rules, groups[g]...)
		}
		b.ingressFinding("ec2", i.id, i.name, i.ips, rules)
	}
	return nil
}

// awsLBID is the "app/name/id" part that ENI descriptions also use.
func awsLBID(arn string) string {
	_, id, found := strings.Cut(arn, ":loadbalancer/")
	if !found {
		return arn
	}
	return id
}

func awsELB(ctx context.Context, b *batch) error {
	const service = "elasticloadbalancing"
	type balancer struct {
		arn string
		r   database.SurfaceResource
	}
	list := []balancer{}
	err := b.c.awsQuery(ctx, service, b.region, elbVersion, "DescribeLoadBalancers", nil, "Marker", func(decode func(any) error) (string, error) {
		var out struct {
			Next  string `xml:"DescribeLoadBalancersResult>NextMarker"`
			Items []struct {
				ARN    string `xml:"LoadBalancerArn"`
				Name   string `xml:"LoadBalancerName"`
				DNS    string `xml:"DNSName"`
				Scheme string `xml:"Scheme"`
			} `xml:"DescribeLoadBalancersResult>LoadBalancers>member"`
		}
		if err := decode(&out); err != nil {
			return "", err
		}
		for _, lb := range out.Items {
			r := database.SurfaceResource{Type: "elb", ID: awsLBID(lb.ARN), Name: lb.Name}
			if lb.Scheme == "internet-facing" {
				r.Domain = lb.DNS
			}
			list = append(list, balancer{lb.ARN, r})
		}
		return out.Next, nil
	})
	if err != nil {
		return err
	}
	for _, lb := range list {
		filter := map[string]string{"LoadBalancerArn": lb.arn}
		err := b.c.awsQuery(ctx, service, b.region, elbVersion, "DescribeListeners", filter, "Marker", func(decode func(any) error) (string, error) {
			var out struct {
				Next  string `xml:"DescribeListenersResult>NextMarker"`
				Ports []int  `xml:"DescribeListenersResult>Listeners>member>Port"`
			}
			err := decode(&out)
			lb.r.Ports = append(lb.r.Ports, out.Ports...)
			return out.Next, err
		})
		if err != nil {
			return err
		}
		b.add(lb.r)
		groups := []string{}
		err = b.c.awsQuery(ctx, service, b.region, elbVersion, "DescribeTargetGroups", filter, "Marker", func(decode func(any) error) (string, error) {
			var out struct {
				Next string   `xml:"DescribeTargetGroupsResult>NextMarker"`
				ARNs []string `xml:"DescribeTargetGroupsResult>TargetGroups>member>TargetGroupArn"`
			}
			err := decode(&out)
			groups = append(groups, out.ARNs...)
			return out.Next, err
		})
		if err != nil {
			return err
		}
		for _, group := range groups {
			err := b.c.awsQuery(ctx, service, b.region, elbVersion, "DescribeTargetHealth", map[string]string{"TargetGroupArn": group}, "", func(decode func(any) error) (string, error) {
				var out struct {
					IDs []string `xml:"DescribeTargetHealthResult>TargetHealthDescriptions>member>Target>Id"`
				}
				err := decode(&out)
				for _, id := range out.IDs {
					if strings.HasPrefix(id, "i-") {
						b.link(resourceKey("elb", lb.r.ID), resourceKey("ec2", id))
					}
				}
				return "", err
			})
			if err != nil {
				return err
			}
		}
	}
	return nil
}

func awsRDS(ctx context.Context, b *batch) error {
	return b.c.awsQuery(ctx, "rds", b.region, rdsVersion, "DescribeDBInstances", map[string]string{"MaxRecords": "100"}, "Marker", func(decode func(any) error) (string, error) {
		var out struct {
			Next  string `xml:"DescribeDBInstancesResult>Marker"`
			Items []struct {
				ID     string `xml:"DBInstanceIdentifier"`
				Engine string `xml:"Engine"`
				Public bool   `xml:"PubliclyAccessible"`
				Host   string `xml:"Endpoint>Address"`
				Port   int    `xml:"Endpoint>Port"`
			} `xml:"DescribeDBInstancesResult>DBInstances>DBInstance"`
		}
		if err := decode(&out); err != nil {
			return "", err
		}
		for _, d := range out.Items {
			r := database.SurfaceResource{Type: "rds", ID: d.ID, Name: d.ID}
			if d.Public && d.Host != "" {
				r.Domain, r.Ports = d.Host, []int{d.Port}
				// Reachability also depends on the VPC security group; the probe verifies it.
				b.databaseFinding(d.ID, d.ID, d.Engine, strings.ToLower(d.Host), d.Port, false)
			}
			b.add(r)
		}
		return out.Next, nil
	})
}

type s3ACL struct {
	Grants []struct {
		URI        string `xml:"Grantee>URI"`
		Canned     string `xml:"Grantee>Canned"` // OBS spelling of "everyone"
		Permission string `xml:"Permission"`
	} `xml:"AccessControlList>Grant"`
}

func (a s3ACL) public() (readable, writable bool) {
	for _, g := range a.Grants {
		if !strings.HasSuffix(g.URI, "/global/AllUsers") && g.Canned != "Everyone" {
			continue
		}
		switch g.Permission {
		case "FULL_CONTROL":
			readable, writable = true, true
		case "WRITE", "WRITE_ACP":
			writable = true
		case "READ":
			readable = true
		}
	}
	return
}

func awsS3(ctx context.Context, b *batch, regions []string) error {
	home := "us-east-1"
	if len(regions) > 0 && strings.HasPrefix(regions[0], "cn-") {
		home = regions[0]
	}
	endpoint := func(region string) string { return "https://s3." + region + "." + awsDomain(region) + "/" }
	var list struct {
		Names []string `xml:"Buckets>Bucket>Name"`
	}
	if err := b.c.awsGet(ctx, "s3", home, endpoint(home), &list); err != nil {
		return err
	}
	jobs := []func(){}
	for _, name := range list.Names {
		jobs = append(jobs, func() {
			r, finding, err := awsBucket(ctx, b.c, name, home, endpoint)
			b.c.mu.Lock()
			defer b.c.mu.Unlock()
			if err != nil {
				b.warn(fmt.Errorf("读取桶 %s 失败: %w", name, err))
				return
			}
			b.add(r)
			if finding != nil {
				finding(b)
			}
		})
	}
	parallel(jobs)
	return nil
}

func awsBucket(ctx context.Context, c *cloudClient, name, home string, endpoint func(string) string) (database.SurfaceResource, func(*batch), error) {
	r := database.SurfaceResource{Type: "bucket", ID: name, Name: name}
	var region string
	if err := c.awsGet(ctx, "s3", home, endpoint(home)+name+"?location=", &region); err != nil {
		return r, nil, err
	}
	switch region = strings.TrimSpace(region); region {
	case "":
		region = "us-east-1"
	case "EU":
		region = "eu-west-1"
	}
	r.Region = region
	base := endpoint(region) + name
	missing := func(err error, code string) error {
		var ce *cloudError
		if errors.As(err, &ce) && ce.Code == code {
			return nil
		}
		return err
	}
	var block struct {
		IgnoreACL  bool `xml:"IgnorePublicAcls"`
		Restricted bool `xml:"RestrictPublicBuckets"`
	}
	if err := missing(c.awsGet(ctx, "s3", region, base+"?publicAccessBlock=", &block), "NoSuchPublicAccessBlockConfiguration"); err != nil {
		return r, nil, err
	}
	var policy struct {
		Public bool `xml:"IsPublic"`
	}
	if err := missing(c.awsGet(ctx, "s3", region, base+"?policyStatus=", &policy), "NoSuchBucketPolicy"); err != nil {
		return r, nil, err
	}
	var acl s3ACL
	if err := c.awsGet(ctx, "s3", region, base+"?acl=", &acl); err != nil {
		return r, nil, err
	}
	readable, writable := acl.public()
	if block.IgnoreACL {
		readable, writable = false, false
	}
	evidence := "桶 ACL 授权给所有人"
	if policy.Public && !block.Restricted {
		readable, evidence = true, "桶策略被 AWS 判定为公开"
	}
	if !readable && !writable {
		return r, nil, nil
	}
	domain := name + ".s3." + region + "." + awsDomain(region)
	r.Domain = domain
	return r, func(b *batch) { b.bucketFinding(name, name, region, domain, readable, writable, evidence) }, nil
}

var awsOctal = regexp.MustCompile(`\\[0-7]{3}`)

func awsRoute53(ctx context.Context, b *batch) error {
	const base = "https://route53.amazonaws.com/2013-04-01/hostedzone"
	type zone struct {
		ID      string `xml:"Id"`
		Private bool   `xml:"Config>PrivateZone"`
	}
	zones, marker := []zone{}, ""
	for page := 0; page < cloudMaxPages; page++ {
		var out struct {
			Zones     []zone `xml:"HostedZones>HostedZone"`
			Truncated bool   `xml:"IsTruncated"`
			Next      string `xml:"NextMarker"`
		}
		target := base
		if marker != "" {
			target += "?marker=" + url.QueryEscape(marker)
		}
		if err := b.c.awsGet(ctx, "route53", "us-east-1", target, &out); err != nil {
			return err
		}
		zones = append(zones, out.Zones...)
		if !out.Truncated || out.Next == "" {
			break
		}
		marker = out.Next
	}
	for _, z := range zones {
		if z.Private {
			continue
		}
		q := url.Values{}
		for page := 0; page < cloudMaxPages; page++ {
			var out struct {
				Records []struct {
					Name   string   `xml:"Name"`
					Type   string   `xml:"Type"`
					Values []string `xml:"ResourceRecords>ResourceRecord>Value"`
					Alias  string   `xml:"AliasTarget>DNSName"`
				} `xml:"ResourceRecordSets>ResourceRecordSet"`
				Truncated bool   `xml:"IsTruncated"`
				NextName  string `xml:"NextRecordName"`
				NextType  string `xml:"NextRecordType"`
				NextID    string `xml:"NextRecordIdentifier"`
			}
			target := base + "/" + strings.TrimPrefix(z.ID, "/hostedzone/") + "/rrset"
			if len(q) > 0 {
				target += "?" + q.Encode()
			}
			if err := b.c.awsGet(ctx, "route53", "us-east-1", target, &out); err != nil {
				return err
			}
			for _, r := range out.Records {
				if awsOctal.MatchString(r.Name) {
					continue // wildcard or non-host label
				}
				if r.Alias != "" && (r.Type == "A" || r.Type == "CNAME") {
					b.dnsRecord(r.Name, "CNAME", []string{strings.TrimPrefix(r.Alias, "dualstack.")})
				} else {
					b.dnsRecord(r.Name, r.Type, r.Values)
				}
			}
			if !out.Truncated {
				break
			}
			q = url.Values{"name": {out.NextName}, "type": {out.NextType}}
			if out.NextID != "" {
				q.Set("identifier", out.NextID)
			}
		}
	}
	return nil
}

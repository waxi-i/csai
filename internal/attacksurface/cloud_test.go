package attacksurface

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"csai/internal/database"
)

func TestPublishedSignatureVectors(t *testing.T) {
	aliyun := url.Values{
		"Timestamp": {"2016-02-23T12:46:24Z"}, "Format": {"XML"}, "AccessKeyId": {"testid"}, "Action": {"DescribeRegions"}, "SignatureMethod": {"HMAC-SHA1"},
		"SignatureNonce": {"3ee8c1b8-83d3-44af-a94f-4e0ad82fd6cf"}, "Version": {"2014-05-26"}, "SignatureVersion": {"1.0"},
	}
	if got := signAliyunRPC("GET", aliyun, "testsecret"); got != "OLeaidS1JvxuMvnyHOwuJ+uX5qY=" {
		t.Errorf("aliyun signature = %s", got)
	}
	req, _ := http.NewRequest("GET", "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08", nil)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	signAWS(req, CloudAccount{AccessKeyID: "AKIDEXAMPLE", AccessKeySecret: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"}, "us-east-1", "iam", time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC))
	if got := req.Header.Get("Authorization"); !strings.HasSuffix(got, "Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7") {
		t.Errorf("aws authorization = %s", got)
	}
	ucloud := url.Values{
		"Action": {"CreateUHostInstance"}, "CPU": {"2"}, "ChargeType": {"Month"}, "DiskSpace": {"10"}, "ImageId": {"f43736e1-65a5-4bea-ad2e-8a46e18883c2"},
		"LoginMode": {"Password"}, "Memory": {"2048"}, "Name": {"Host01"}, "Password": {"VUNsb3VkLmNu"}, "PublicKey": {"ucloudsomeone@example.com1296235120854146120"},
		"Quantity": {"1"}, "Region": {"cn-bj2"}, "Zone": {"cn-bj2-04"},
	}
	if got := signUCloud(ucloud, "46f09bb9fab4f12dfc160dae12273d5332b5debe"); got != "4f9ef5df2abab2c6fccd1e9515cb7e2df8c6bb65" {
		t.Errorf("ucloud signature = %s", got)
	}
}

// fakeCloud answers by "host path action"; anything unknown is a 403.
type fakeCloud struct {
	t       *testing.T
	replies map[string]string
}

func (f fakeCloud) RoundTrip(req *http.Request) (*http.Response, error) {
	q := req.URL.Query()
	key := req.URL.Host + req.URL.Path
	if a := q.Get("Action"); a != "" {
		key = strings.Split(req.URL.Host, ".")[0] + " " + a
		if q.Get("Signature") == "" && req.Header.Get("Authorization") == "" {
			f.t.Errorf("unsigned request %s", key)
		}
	} else {
		if req.Header.Get("Authorization") == "" {
			f.t.Errorf("unsigned request %s", key)
		}
		for _, sub := range []string{"acl", "location", "policyStatus", "publicAccessBlock"} {
			if _, ok := q[sub]; ok {
				key += "?" + sub
			}
		}
	}
	if req.Method != http.MethodGet {
		f.t.Errorf("collector must only read, got %s", req.Method)
	}
	status, body := 200, ""
	if reply, ok := f.replies[key]; ok {
		body = reply
	} else {
		status, body = 403, `{"Code":"Forbidden.RAM","Message":"not authorized: `+key+`"}`
	}
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}, Request: req}, nil
}

func syncFake(t *testing.T, provider string, regions []string, replies map[string]string) *Inventory {
	t.Helper()
	c := newCloudClient(CloudAccount{ID: "acc", Name: "测试", Provider: provider, AccessKeyID: "id", AccessKeySecret: "secret", Regions: regions}, fakeCloud{t, replies})
	c.backoff = time.Millisecond
	inv, err := c.sync(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return inv
}

func chains(inv *Inventory) []string {
	exposures := []*database.Exposure{}
	for i := range inv.Findings {
		inv.Findings[i].Status = database.ExposureOpen
		exposures = append(exposures, &inv.Findings[i])
	}
	out := []string{}
	for _, p := range BuildPaths(inv.Resources, inv.Edges, exposures) {
		keys := []string{}
		for _, n := range p.Nodes {
			keys = append(keys, n.Key)
		}
		out = append(out, p.Severity+" "+strings.Join(keys, " > "))
	}
	return out
}

func mustContain(t *testing.T, list []string, want string) {
	t.Helper()
	for _, item := range list {
		if item == want {
			return
		}
	}
	t.Errorf("missing %q in %q", want, list)
}

func TestAliyunInventory(t *testing.T) {
	inv := syncFake(t, ProviderAliyun, []string{"cn-hangzhou"}, map[string]string{
		"vpc DescribeEipAddresses":                `{"EipAddresses":{"EipAddress":[{"AllocationId":"eip-1","IpAddress":"47.1.1.1","Name":"web","InstanceId":"lb-1","InstanceType":"SlbInstance"}]}}`,
		"ecs DescribeInstances":                   `{"Instances":{"Instance":[{"InstanceId":"i-1","InstanceName":"app","PublicIpAddress":{"IpAddress":["47.1.1.2"]},"EipAddress":{"IpAddress":""},"SecurityGroupIds":{"SecurityGroupId":["sg-1"]}}]}}`,
		"ecs DescribeSecurityGroupAttribute":      `{"SecurityGroupName":"default","Permissions":{"Permission":[{"IpProtocol":"TCP","PortRange":"22/22","SourceCidrIp":"0.0.0.0/0","Policy":"Accept"},{"IpProtocol":"TCP","PortRange":"3306/3306","SourceCidrIp":"10.0.0.0/8","Policy":"Accept"},{"IpProtocol":"TCP","PortRange":"6379/6379","SourceCidrIp":"0.0.0.0/0","Policy":"Drop"}]}}`,
		"slb DescribeLoadBalancers":               `{"LoadBalancers":{"LoadBalancer":[{"LoadBalancerId":"lb-1","LoadBalancerName":"lb","Address":"10.0.0.1","AddressType":"intranet"}]}}`,
		"slb DescribeLoadBalancerAttribute":       `{"ListenerPortsAndProtocol":{"ListenerPortAndProtocol":[{"ListenerPort":8443}]},"BackendServers":{"BackendServer":[]}}`,
		"slb DescribeVServerGroups":               `{"VServerGroups":{"VServerGroup":[{"VServerGroupId":"rsp-1"}]}}`,
		"slb DescribeVServerGroupAttribute":       `{"BackendServers":{"BackendServer":[{"ServerId":"i-1","Port":80}]}}`,
		"alb ListLoadBalancers":                   `{"LoadBalancers":[]}`,
		"nlb ListLoadBalancers":                   `{"LoadBalancers":[]}`,
		"rds DescribeDBInstances":                 `{"Items":{"DBInstance":[{"DBInstanceId":"rm-1","Engine":"MySQL"}]}}`,
		"rds DescribeDBInstanceNetInfo":           `{"DBInstanceNetInfos":{"DBInstanceNetInfo":[{"ConnectionString":"rm-1.mysql.rds.aliyuncs.com","IPAddress":"47.1.1.3","IPType":"Public","Port":"3306"}]}}`,
		"rds DescribeDBInstanceIPArrayList":       `{"Items":{"DBInstanceIPArray":[{"SecurityIPList":"10.0.0.0/8,0.0.0.0/0"}]}}`,
		"alidns DescribeDomains":                  `{"Domains":{"Domain":[{"DomainName":"example.com"}]}}`,
		"alidns DescribeDomainRecords":            `{"DomainRecords":{"Record":[{"RR":"www","Type":"A","Value":"47.1.1.1","Status":"ENABLE"},{"RR":"*","Type":"A","Value":"47.1.1.1","Status":"ENABLE"},{"RR":"in","Type":"A","Value":"10.1.1.1","Status":"ENABLE"}]}}`,
		"oss-cn-hangzhou.aliyuncs.com/":           `<ListAllMyBucketsResult><Buckets><Bucket><Name>files</Name><Location>oss-cn-hangzhou</Location><ExtranetEndpoint>oss-cn-hangzhou.aliyuncs.com</ExtranetEndpoint></Bucket></Buckets></ListAllMyBucketsResult>`,
		"files.oss-cn-hangzhou.aliyuncs.com/?acl": `<AccessControlPolicy><AccessControlList><Grant>public-read-write</Grant></AccessControlList></AccessControlPolicy>`,
	})
	if len(inv.Warnings) != 0 || len(inv.Completed) != 8 {
		t.Fatalf("warnings=%q completed=%q", inv.Warnings, inv.Completed)
	}
	got := chains(inv)
	mustContain(t, got, "medium eip:eip-1 > clb:lb-1 > ecs:i-1")
	mustContain(t, got, "medium ecs:i-1")
	mustContain(t, got, "high rds:rm-1")
	mustContain(t, got, "critical bucket:files")
	for _, e := range inv.Findings {
		if e.RuleID == "cloud.ingress_open" && (strings.Contains(e.Evidence, "3306") || strings.Contains(e.Evidence, "6379") || !strings.Contains(e.Evidence, "22(SSH)")) {
			t.Errorf("ingress evidence: %s", e.Evidence)
		}
	}
	for _, r := range inv.Resources {
		if r.Type == "dns" && r.ID != "www.example.com" {
			t.Errorf("unexpected dns row %s", r.ID)
		}
	}
}

func TestMissingPermissionIsNotCompleted(t *testing.T) {
	inv := syncFake(t, ProviderAliyun, []string{"cn-hangzhou"}, map[string]string{
		"vpc DescribeEipAddresses": `{"EipAddresses":{"EipAddress":[]}}`,
	})
	if len(inv.Completed) != 1 || inv.Completed[0] != "cn-hangzhou|eip" {
		t.Fatalf("completed = %q", inv.Completed)
	}
	if len(inv.Warnings) != 7 || !strings.Contains(inv.Warnings[0], "只读权限不足") {
		t.Fatalf("warnings = %q", inv.Warnings)
	}
}

func TestAWSInventory(t *testing.T) {
	inv := syncFake(t, ProviderAWS, []string{"us-west-2"}, map[string]string{
		"ec2 DescribeAddresses":                                `<R><addressesSet><item><publicIp>52.1.1.1</publicIp><allocationId>eipalloc-1</allocationId><instanceId>i-1</instanceId></item></addressesSet></R>`,
		"ec2 DescribeInstances":                                `<R><reservationSet><item><instancesSet><item><instanceId>i-1</instanceId><ipAddress>52.1.1.1</ipAddress><instanceState><name>running</name></instanceState><groupSet><item><groupId>sg-1</groupId></item></groupSet><tagSet><item><key>Name</key><value>api</value></item></tagSet></item></instancesSet></item></reservationSet></R>`,
		"ec2 DescribeNetworkInterfaces":                        `<R><networkInterfaceSet><item><networkInterfaceId>eni-lb</networkInterfaceId><description>ELB app/web/abc</description><association><publicIp>52.1.1.2</publicIp></association></item></networkInterfaceSet></R>`,
		"ec2 DescribeSecurityGroups":                           `<R><securityGroupInfo><item><groupId>sg-1</groupId><groupName>open</groupName><ipPermissions><item><ipProtocol>-1</ipProtocol><ipRanges><item><cidrIp>0.0.0.0/0</cidrIp></item></ipRanges></item></ipPermissions></item></securityGroupInfo></R>`,
		"elasticloadbalancing DescribeLoadBalancers":           `<R><DescribeLoadBalancersResult><LoadBalancers><member><LoadBalancerArn>arn:aws:elasticloadbalancing:us-west-2:1:loadbalancer/app/web/abc</LoadBalancerArn><LoadBalancerName>web</LoadBalancerName><DNSName>web-1.us-west-2.elb.amazonaws.com</DNSName><Scheme>internet-facing</Scheme></member></LoadBalancers></DescribeLoadBalancersResult></R>`,
		"elasticloadbalancing DescribeListeners":               `<R><DescribeListenersResult><Listeners><member><Port>8443</Port></member></Listeners></DescribeListenersResult></R>`,
		"elasticloadbalancing DescribeTargetGroups":            `<R><DescribeTargetGroupsResult><TargetGroups><member><TargetGroupArn>tg</TargetGroupArn></member></TargetGroups></DescribeTargetGroupsResult></R>`,
		"elasticloadbalancing DescribeTargetHealth":            `<R><DescribeTargetHealthResult><TargetHealthDescriptions><member><Target><Id>i-1</Id></Target></member></TargetHealthDescriptions></DescribeTargetHealthResult></R>`,
		"rds DescribeDBInstances":                              `<R><DescribeDBInstancesResult><DBInstances><DBInstance><DBInstanceIdentifier>db</DBInstanceIdentifier><Engine>mysql</Engine><PubliclyAccessible>true</PubliclyAccessible><Endpoint><Address>db.x.us-west-2.rds.amazonaws.com</Address><Port>3306</Port></Endpoint></DBInstance></DBInstances></DescribeDBInstancesResult></R>`,
		"s3.us-east-1.amazonaws.com/":                          `<R><Buckets><Bucket><Name>pub</Name></Bucket></Buckets></R>`,
		"s3.us-east-1.amazonaws.com/pub?location":              `<LocationConstraint>us-west-2</LocationConstraint>`,
		"s3.us-west-2.amazonaws.com/pub?publicAccessBlock":     `<R><IgnorePublicAcls>true</IgnorePublicAcls></R>`,
		"s3.us-west-2.amazonaws.com/pub?policyStatus":          `<PolicyStatus><IsPublic>true</IsPublic></PolicyStatus>`,
		"s3.us-west-2.amazonaws.com/pub?acl":                   `<A><AccessControlList><Grant><Grantee><URI>http://acs.amazonaws.com/groups/global/AllUsers</URI></Grantee><Permission>WRITE</Permission></Grant></AccessControlList></A>`,
		"route53.amazonaws.com/2013-04-01/hostedzone":          `<R><HostedZones><HostedZone><Id>/hostedzone/Z1</Id><Config><PrivateZone>false</PrivateZone></Config></HostedZone></HostedZones><IsTruncated>false</IsTruncated></R>`,
		"route53.amazonaws.com/2013-04-01/hostedzone/Z1/rrset": `<R><ResourceRecordSets><ResourceRecordSet><Name>app.example.com.</Name><Type>A</Type><AliasTarget><DNSName>dualstack.web-1.us-west-2.elb.amazonaws.com.</DNSName></AliasTarget></ResourceRecordSet></ResourceRecordSets><IsTruncated>false</IsTruncated></R>`,
	})
	if len(inv.Warnings) != 0 || len(inv.Completed) != 5 {
		t.Fatalf("warnings=%q completed=%q", inv.Warnings, inv.Completed)
	}
	got := chains(inv)
	mustContain(t, got, "high eip:eipalloc-1 > ec2:i-1")
	mustContain(t, got, "high eni:eni-lb > elb:app/web/abc > ec2:i-1")
	mustContain(t, got, "medium bucket:pub") // the public ACL is blocked, the policy is not
	mustContain(t, got, "medium rds:db")
}

func TestHuaweiInventory(t *testing.T) {
	vpc, ecs, elb := "vpc.ap-southeast-3.myhuaweicloud.com", "ecs.ap-southeast-3.myhuaweicloud.com", "elb.ap-southeast-3.myhuaweicloud.com/v3/p1/elb/"
	inv := syncFake(t, ProviderHuawei, nil, map[string]string{
		"iam.myhuaweicloud.com/v3/projects":                    `{"projects":[{"id":"p1","name":"ap-southeast-3","enabled":true},{"id":"p0","name":"MOS","enabled":true}]}`,
		vpc + "/v3/p1/eip/publicips":                           `{"publicips":[{"id":"e1","public_ip_address":"110.239.1.1","associate_instance_type":"ELB","associate_instance_id":"lb1"},{"id":"e2","public_ip_address":"110.239.1.2","associate_instance_type":"PORT","associate_instance_id":"port","vnic":{"device_id":"s1","device_owner":"compute:az1"}}]}`,
		ecs + "/v1/p1/cloudservers/detail":                     `{"servers":[{"id":"s1","name":"node","addresses":{"v":[{"addr":"192.168.0.5","OS-EXT-IPS:type":"fixed"},{"addr":"110.239.1.2","OS-EXT-IPS:type":"floating"}]},"security_groups":[{"id":"g1","name":"web"}]}]}`,
		vpc + "/v1/p1/security-groups":                         `{"security_groups":[{"id":"g1","name":"web","security_group_rules":[{"direction":"ingress","ethertype":"IPv4","protocol":"tcp","port_range_min":6379,"port_range_max":6379,"remote_ip_prefix":"0.0.0.0/0"},{"direction":"ingress","ethertype":"IPv4","remote_group_id":"g1"}]}]}`,
		elb + "listeners":                                      `{"listeners":[{"id":"l1","protocol_port":443,"loadbalancers":[{"id":"lb1"}]}]}`,
		elb + "pools":                                          `{"pools":[{"id":"pool1","loadbalancers":[{"id":"lb1"}]}]}`,
		elb + "loadbalancers":                                  `{"loadbalancers":[{"id":"lb1","name":"gw","eips":[{"eip_address":"110.239.1.1"}]}]}`,
		elb + "pools/pool1/members":                            `{"members":[{"id":"m1","address":"192.168.0.5"}]}`,
		"rds.ap-southeast-3.myhuaweicloud.com/v3/p1/instances": `{"instances":[{"id":"db1","name":"db","public_ips":["110.239.1.3"],"port":3306,"datastore":{"type":"MySQL"}}]}`,
		"dns.myhuaweicloud.com/v2/recordsets":                  `{"recordsets":[{"id":"r1","name":"a.example.com.","type":"A","status":"ACTIVE","records":["110.239.1.1"]}]}`,
		"obs.cn-north-4.myhuaweicloud.com/":                    `<R><Buckets><Bucket><Name>b1</Name><Location>ap-southeast-3</Location></Bucket></Buckets></R>`,
		"b1.obs.ap-southeast-3.myhuaweicloud.com/?acl":         `<A><AccessControlList><Grant><Grantee><Canned>Everyone</Canned></Grantee><Permission>READ</Permission></Grant></AccessControlList></A>`,
	})
	if len(inv.Warnings) != 0 || len(inv.Completed) != 6 {
		t.Fatalf("warnings=%q completed=%q", inv.Warnings, inv.Completed)
	}
	got := chains(inv)
	mustContain(t, got, "medium eip:e1 > elb:lb1 > ecs:s1") // member joined by private address
	mustContain(t, got, "medium eip:e2 > ecs:s1")
	mustContain(t, got, "medium bucket:b1")
	if strings.Contains(strings.Join(got, "\n"), "high") {
		t.Errorf("a rule limited to a security group must not count as open: %q", got)
	}
}

func TestUCloudInventory(t *testing.T) {
	inv := syncFake(t, ProviderUCloud, []string{"cn-bj2"}, map[string]string{
		"api GetProjectList":           `{"RetCode":0,"ProjectSet":[{"ProjectId":"org-1"}]}`,
		"api DescribeEIP":              `{"RetCode":0,"EIPSet":[{"EIPId":"eip-1","EIPAddr":[{"IP":"106.75.1.1"}],"Resource":{"ResourceID":"ulb-1","ResourceType":"ulb"}},{"EIPId":"eip-2","EIPAddr":[{"IP":"106.75.1.2"}],"Resource":{"ResourceID":"uhost-1","ResourceType":"uhost"}}]}`,
		"api DescribeUHostInstance":    `{"RetCode":0,"UHostSet":[{"UHostId":"uhost-1","Name":"h","IPSet":[{"IP":"10.9.0.1","Type":"Private"},{"IP":"106.75.1.2","Type":"BGP"}]}]}`,
		"api DescribeFirewall":         `{"RetCode":0,"DataSet":[{"FWId":"fw-1","Name":"open","Rule":[{"DstPort":"3389","ProtocolType":"TCP","RuleAction":"ACCEPT","SrcIP":"0.0.0.0/0"}]}]}`,
		"api DescribeFirewallResource": `{"RetCode":0,"ResourceSet":[{"ResourceID":"uhost-1"}]}`,
		"api DescribeULB":              `{"RetCode":0,"DataSet":[{"ULBId":"ulb-1","Name":"lb","IPSet":[{"EIP":"106.75.1.1"}],"VServerSet":[{"FrontendPort":443,"BackendSet":[{"ResourceId":"uhost-1"}]}]}]}`,
		"api DescribeBucket":           `{"RetCode":230,"Message":"no permission"}`,
	})
	if len(inv.Completed) != 3 || len(inv.Warnings) != 1 {
		t.Fatalf("warnings=%q completed=%q", inv.Warnings, inv.Completed)
	}
	got := chains(inv)
	mustContain(t, got, "medium eip:eip-1 > ulb:ulb-1 > uhost:uhost-1")
	mustContain(t, got, "medium eip:eip-2 > uhost:uhost-1")
}

func TestLoadAccounts(t *testing.T) {
	path := filepath.Join(t.TempDir(), AccountsFileName)
	if accounts, err := LoadAccounts(path); err != nil || accounts != nil {
		t.Fatalf("missing file: %v %v", accounts, err)
	}
	body := "accounts:\n  - {id: a, provider: Aliyun, access_key_id: AK, access_key_secret: '${ASM_TEST_SECRET}'}\n  - {id: b, provider: aws, disabled: true}\n"
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadAccounts(path); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Fatalf("a world-readable key file must be refused: %v", err)
	}
	_ = os.Chmod(path, 0o600)
	if _, err := LoadAccounts(path); err == nil {
		t.Fatal("an unset secret variable must be refused")
	}
	t.Setenv("ASM_TEST_SECRET", "s3cret")
	accounts, err := LoadAccounts(path)
	if err != nil || len(accounts) != 1 || accounts[0].AccessKeySecret != "s3cret" || accounts[0].Provider != ProviderAliyun {
		t.Fatalf("accounts=%+v err=%v", accounts, err)
	}
}

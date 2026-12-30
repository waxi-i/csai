package attacksurface

import (
	"fmt"
	"sort"
	"strings"
)

const (
	CategoryService     = "sensitive_service"
	CategoryAdmin       = "admin_console"
	CategoryCloudConfig = "cloud_config"
	CategoryCertificate = "certificate"
	CategoryDNS         = "dns"
	CategoryLeak        = "info_leak"
)

type portRule struct {
	name, severity string
}

// sensitivePorts should not be reachable from the whole internet.
var sensitivePorts = map[int]portRule{
	21: {"FTP", "medium"}, 22: {"SSH", "medium"}, 23: {"Telnet", "high"}, 111: {"RPC", "medium"}, 135: {"MSRPC", "high"},
	139: {"NetBIOS", "high"}, 389: {"LDAP", "high"}, 445: {"SMB", "high"}, 512: {"rexec", "high"}, 513: {"rlogin", "high"},
	873: {"rsync", "high"}, 1433: {"SQL Server", "high"}, 1521: {"Oracle", "high"}, 2049: {"NFS", "high"}, 2181: {"ZooKeeper", "high"},
	2375: {"Docker API", "high"}, 2376: {"Docker API (TLS)", "medium"}, 2379: {"etcd", "high"}, 3306: {"MySQL", "high"}, 3389: {"RDP", "high"},
	4369: {"Erlang EPMD", "medium"}, 5432: {"PostgreSQL", "high"}, 5601: {"Kibana", "medium"}, 5672: {"RabbitMQ", "medium"},
	5900: {"VNC", "high"}, 5984: {"CouchDB", "high"}, 6379: {"Redis", "high"}, 6443: {"Kubernetes API", "medium"}, 7001: {"WebLogic", "medium"},
	8848: {"Nacos", "high"}, 9042: {"Cassandra", "high"}, 9092: {"Kafka", "high"}, 9200: {"Elasticsearch", "high"}, 9300: {"Elasticsearch 节点通信", "high"},
	10250: {"Kubelet API", "high"}, 10255: {"Kubelet 只读 API", "high"}, 11211: {"Memcached", "high"}, 15672: {"RabbitMQ 管理台", "medium"},
	27017: {"MongoDB", "high"}, 50070: {"Hadoop NameNode", "high"},
}

// webPorts are probed for HTTP but are not a finding by themselves.
var webPorts = []int{80, 81, 443, 3000, 5000, 7002, 8000, 8001, 8008, 8080, 8081, 8088, 8090, 8443, 8888, 9000, 9001, 9090, 9443}

func defaultPorts() []int {
	out := append([]int{}, webPorts...)
	for port := range sensitivePorts {
		out = append(out, port)
	}
	return uniquePorts(out)
}

func uniquePorts(ports []int) []int {
	seen, out := map[int]bool{}, []int{}
	for _, p := range ports {
		if p > 0 && p <= 65535 && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Ints(out)
	return out
}

func describePorts(ports []int) string {
	parts := make([]string, len(ports))
	for i, p := range ports {
		parts[i] = fmt.Sprintf("%d(%s)", p, sensitivePorts[p].name)
	}
	return strings.Join(parts, "、")
}

type httpPage struct {
	status int
	header map[string][]string
	title  string
	body   string
}

func (p httpPage) headerValue(name string) string {
	for k, v := range p.header {
		if strings.EqualFold(k, name) && len(v) > 0 {
			return v[0]
		}
	}
	return ""
}

// consoles are recognised from the landing page only.
var consoles = []struct {
	name  string
	match func(httpPage) bool
}{
	{"Jenkins", func(p httpPage) bool { return p.headerValue("X-Jenkins") != "" }},
	{"Kibana", func(p httpPage) bool {
		return p.headerValue("kbn-name") != "" || p.title == "Kibana" || p.title == "Elastic"
	}},
	{"Grafana", func(p httpPage) bool { return p.title == "Grafana" }},
	{"Prometheus", func(p httpPage) bool { return strings.HasPrefix(p.title, "Prometheus Time Series") }},
	{"RabbitMQ 管理台", func(p httpPage) bool { return p.title == "RabbitMQ Management" }},
	{"phpMyAdmin", func(p httpPage) bool { return strings.Contains(p.title, "phpMyAdmin") }},
	{"GitLab", func(p httpPage) bool { return strings.Contains(p.title, "GitLab") }},
	{"Harbor", func(p httpPage) bool { return p.title == "Harbor" }},
	{"SonarQube", func(p httpPage) bool { return p.title == "SonarQube" }},
	{"MinIO Console", func(p httpPage) bool { return p.title == "MinIO Console" || p.title == "MinIO Browser" }},
	{"Portainer", func(p httpPage) bool { return p.title == "Portainer" }},
	{"Kubernetes Dashboard", func(p httpPage) bool { return p.title == "Kubernetes Dashboard" }},
	{"XXL-JOB", func(p httpPage) bool { return strings.Contains(p.body, "xxl-job") }},
	{"Consul", func(p httpPage) bool { return strings.HasPrefix(p.title, "Consul") }},
	{"Tomcat Manager", func(p httpPage) bool { return strings.HasPrefix(p.title, "Apache Tomcat/") }},
}

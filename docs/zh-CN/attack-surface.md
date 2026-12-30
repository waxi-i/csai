# 资产暴露管理

入口：**资产管理 → 资产暴露管理**。从云账号只读同步公网入口，再从外部探测验证，列出自有系统的暴露点。支持阿里云、华为云、AWS、UCloud。

## 上手

1. 在每个云上单独创建一个**只读**子账号，权限见下表。
2. 在页面「数据接入」里新建云账号并填写密钥；或把 `cloud_accounts.example.yaml` 复制为 `cloud_accounts.yaml`，放到 `config.yaml` 同一目录（Docker 为 `./config/`，文件属主须是容器内的运行用户，即 UID 10001），填好密钥后执行 `chmod 600`。权限更宽时系统拒绝读取。
3. 在「数据接入」里确认账号已列出并点「测试」，再到「扫描策略」按需填写额外授权目标和排除目标。
4. 点「开始扫描」。确认结果后再启用定时扫描。

配置文件里的值可以写成 `${环境变量名}`。

## 最小权限

| 云 | 权限 |
|---|---|
| 阿里云 | `ecs:Describe*`、`vpc:DescribeEipAddresses`、`slb:Describe*`、`alb:List*`、`nlb:List*`、`rds:Describe*`、`alidns:Describe*`、`oss:ListBuckets`、`oss:GetBucketAcl` |
| 华为云 | IAM 项目列表，以及 VPC、ECS、ELB、RDS、DNS 的只读策略；OBS 的列举桶和读取桶 ACL |
| AWS | `ec2:Describe*`、`elasticloadbalancing:Describe*`、`rds:DescribeDBInstances`、`route53:ListHostedZones`、`route53:ListResourceRecordSets`、`s3:ListAllMyBuckets`、`s3:GetBucketLocation`、`s3:GetBucketAcl`、`s3:GetBucketPolicyStatus`、`s3:GetBucketPublicAccessBlock` |
| UCloud | `GetProjectList`、`GetRegion`、`DescribeEIP`、`DescribeUHostInstance`、`DescribeFirewall`、`DescribeFirewallResource`、`DescribeULB`、`DescribeBucket` |

缺少某项权限时，那一类资源会在任务记录里提示，其余照常同步。

## 数据接入

页面右上角「数据接入」可以新建、编辑、测试、停用和删除云账号与资产数据源，需要 `attacksurface:config` 权限（默认仅管理员），改动立即生效并记审计。也可以继续用服务器上的配置文件，两种方式可同时使用；文件里的条目在页面上只能测试。

- 密钥用 AES-256-GCM 加密后存数据库，保存后不再显示。加密密钥是 `config.yaml` 同目录的 `asset_secret.key`（首次保存时生成，权限 600）。
- **备份时要把 `asset_secret.key` 和数据库分开保管**。它丢失后已存的密钥无法解密，同步和扫描会报错，需要逐个重新填写或停用。
- 修改数据源的主机、端口、用户名或 TLS 时，必须重新输入密码。
- 页面里填的 `${环境变量}` 不会展开，只有配置文件支持。
- 请通过 HTTPS 访问后再填写密钥。

## 资产数据源（MySQL）

可以从已有的资产管理平台读取资产，不配云账号也能得到公网清单。

1. 在 MySQL 上建一个只读账号，只授权用到的表。
2. 在「数据接入」里新建资产数据源；或把 `asset_sources.example.yaml` 复制为 `asset_sources.yaml`，放到 `config.yaml` 同一目录，填好连接信息后执行 `chmod 600`。
3. 在「数据接入」里点「测试」，核对公网 IP 和域名数量，再点「仅同步资产」。

| 设置 | 作用 |
|---|---|
| `queries` | 每条是一个 SELECT，用 `AS` 把列对应到 CSAI 字段；表结构变化时只改这里 |
| `import` | 把公网 IP 和域名写入资产库，并用平台里的负责人、部门等覆盖原值 |
| `scan` | 默认 `false`，只登记不探测；`true` 表示授权对这些公网资产做外部探测 |
| `tls` | 默认 `required`：加密但不校验证书 |

- **要查当前快照，不要查历史表**。历史表里的 IP 可能早已释放，现在属于别人。
- 内网地址会忽略。EIP 与主机、负载均衡有相同 IP 时，会连成一条路径。
- 查询失败、返回 0 行，或某个账号的某类资产消失、减少一半以上，都按采集异常处理：保留旧数据，不标记已修复。
- 云账号和数据源里的资产，超过 7 天没有被同步确认就不再探测。

## 扫描范围

默认拒绝，只探测三类目标：已配置云账号名下的公网资产、`scan: true` 的数据源里的公网资产，和策略里明确写出的授权目标。

- 排除目标优先级最高；内网、回环、云元数据等地址始终拒绝。目前只支持 IPv4。
- `*.example.com` 只授权资产库里已有的匹配域名，不会主动枚举子域名。
- 云端 DNS 记录和手动填写的域名只探测 Web 端口，因为它们的地址可能与他人共用。
- 探测为 TCP 连接、TLS 握手、HTTP GET 和少量只读协议命令，不登录、不爆破、不发送利用代码。

**扫描出口必须在公网侧。** 如果 CSAI 部署在同一个 VPC，或出口 IP 在安全组白名单里，看到的结果会比真实外网多。出口如果经过透明代理，扫描会直接终止。

## 什么时候标记为已修复

只有两种情况会自动标记：复扫确认端口已关闭或规则不再命中；完整同步确认资源或配置已不存在（数据源里的资产被移除也算，但不代表端口确认已关）。权限不足、接口报错、扫描出口断网、账号文件丢失、修改策略都不会触发。

账号移除或停用后，旧数据会保留并停止探测。确认下线后，在「数据接入」里清除。

## 权限

| 权限 | 作用 |
|---|---|
| `attacksurface:read` | 查看 |
| `attacksurface:write` | 处置暴露点、确认边界资产 |
| `attacksurface:execute` | 启动、取消扫描 |
| `attacksurface:config` | 修改策略、测试数据源、清除账号数据；默认仅管理员 |

数据属于整个组织，数据范围不是「全部」的用户不能访问。转为漏洞还需要 `vulnerability:write`，加入资产库还需要 `asset:write`。

## 已知限制

- 安全组按放行规则判断，不计算优先级、拒绝规则和网络 ACL，因此云配置类结论可能偏多，以外部探测结果为准。
- 存储桶只检查 ACL（AWS 另检查公开策略）；阿里云、华为云、UCloud 的 Bucket Policy 未检查。
- 未覆盖 NAT 网关 DNAT、K8s 公网 API Server、CDN / WAF 源站。计划见仓库根目录 `TODO.md`。

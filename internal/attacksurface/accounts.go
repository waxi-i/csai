// Package attacksurface inventories what the organisation exposes to the
// internet: it reads cloud accounts with read-only calls, then verifies the
// result from the outside.
package attacksurface

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	ProviderAliyun = "aliyun"
	ProviderHuawei = "huawei"
	ProviderAWS    = "aws"
	ProviderUCloud = "ucloud"

	// AccountsFileName sits next to the resolved config.yaml. It is separate so
	// that cloud keys never enter the main config, its API or its backups.
	AccountsFileName = "cloud_accounts.yaml"
)

// CloudAccount is one read-only cloud identity. Values may be written as
// ${ENV_NAME} to keep the secret out of the file.
type CloudAccount struct {
	ID              string   `yaml:"id"`
	Name            string   `yaml:"name"`
	Provider        string   `yaml:"provider"`
	AccessKeyID     string   `yaml:"access_key_id"`
	AccessKeySecret string   `yaml:"access_key_secret"`
	SessionToken    string   `yaml:"session_token"`
	Regions         []string `yaml:"regions"`
	Disabled        bool     `yaml:"disabled"`

	managed bool // entered in the UI, not in the file
}

var (
	accountIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	regionPattern    = regexp.MustCompile(`^[a-z0-9-]{2,40}$`)
	envRefPattern    = regexp.MustCompile(`^\$\{([A-Za-z_][A-Za-z0-9_]*)\}$`)
)

func AccountsPath(configPath string) string {
	if resolved, err := filepath.EvalSymlinks(configPath); err == nil {
		configPath = resolved
	}
	return filepath.Join(filepath.Dir(configPath), AccountsFileName)
}

// LoadAccounts reads the file on every call, so edits apply without a restart.
// A missing file means no account is configured.
func LoadAccounts(path string) ([]CloudAccount, error) {
	var doc struct {
		Accounts []CloudAccount `yaml:"accounts"`
	}
	if found, err := readSecretYAML(path, AccountsFileName, &doc); err != nil || !found {
		return nil, err
	}
	seen := map[string]bool{}
	active := []CloudAccount{}
	for i := range doc.Accounts {
		a := doc.Accounts[i]
		if !accountIDPattern.MatchString(a.ID) {
			return nil, fmt.Errorf("第 %d 个云账号的 id 无效，只能用字母、数字、下划线和短横线", i+1)
		}
		if seen[a.ID] {
			return nil, fmt.Errorf("云账号 id 重复：%s", a.ID)
		}
		seen[a.ID] = true
		a.Provider = strings.ToLower(strings.TrimSpace(a.Provider))
		a.Name = firstNonEmpty(a.Name, a.ID)
		// Only the file may refer to environment variables. A value typed in the
		// UI must not, or it could send any server secret to a chosen host.
		for _, field := range []*string{&a.AccessKeyID, &a.AccessKeySecret, &a.SessionToken} {
			*field = expandSecret(*field)
		}
		if err := checkAccount(&a); err != nil {
			return nil, err
		}
		if !a.Disabled {
			active = append(active, a)
		}
	}
	return active, nil
}

func checkAccount(a *CloudAccount) error {
	if collectors[a.Provider] == nil {
		return fmt.Errorf("云账号 %s 的 provider 无效，可选 aliyun / huawei / aws / ucloud", a.Name)
	}
	for _, region := range a.Regions {
		if !regionPattern.MatchString(region) {
			return fmt.Errorf("云账号 %s 的区域名无效", a.Name)
		}
	}
	if !a.Disabled && (a.AccessKeyID == "" || a.AccessKeySecret == "") {
		return fmt.Errorf("云账号 %s 缺少 access_key_id 或 access_key_secret", a.Name)
	}
	return nil
}

// readSecretYAML loads a file that holds credentials. It reports false when the
// file does not exist.
func readSecretYAML(path, name string, doc any) (bool, error) {
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return false, fmt.Errorf("%s 含密钥，但其他用户可读，请执行 chmod 600", name)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	if err := yaml.Unmarshal(raw, doc); err != nil {
		// yaml errors can quote the offending value; never echo a key.
		return false, fmt.Errorf("%s 不是有效的 YAML", name)
	}
	return true, nil
}

// expandSecret resolves a value written as ${ENV_NAME}.
func expandSecret(value string) string {
	value = strings.TrimSpace(value)
	if m := envRefPattern.FindStringSubmatch(value); m != nil {
		return strings.TrimSpace(os.Getenv(m[1]))
	}
	return value
}

package attacksurface

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"csai/internal/database"
)

const (
	ConnectionCloud = "cloud"
	ConnectionMySQL = "mysql"

	// SecretKeyFileName holds the key for credentials entered in the UI. It sits
	// next to config.yaml, so a copy of the database alone reveals nothing.
	SecretKeyFileName = "asset_secret.key"
)

var (
	ErrConnectionNotFound = errors.New("接入配置不存在")

	hostPattern     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,252}$`)
	fileSQLPattern  = regexp.MustCompile(`(?i)\binto\s+(outfile|dumpfile)\b`)
	errSecretBroken = errors.New("已保存的密钥无法解密（" + SecretKeyFileName + " 丢失或已更换），请重新填写")
)

// InputError is a mistake in the submitted form; its text is shown to the user.
type InputError struct{ Message string }

func (e InputError) Error() string { return e.Message }

// Connection is a cloud account or asset source managed in the UI. The secret
// fields are accepted on input and never returned.
type Connection struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"`
	Name     string `json:"name"`
	Disabled bool   `json:"disabled"`

	Provider string   `json:"provider,omitempty"`
	Regions  []string `json:"regions,omitempty"`
	KeyHint  string   `json:"key_hint,omitempty"`

	Host     string        `json:"host,omitempty"`
	Port     int           `json:"port,omitempty"`
	Database string        `json:"database,omitempty"`
	Username string        `json:"username,omitempty"`
	TLS      string        `json:"tls,omitempty"`
	Scan     bool          `json:"scan"`
	Import   bool          `json:"import"`
	Queries  []SourceQuery `json:"queries,omitempty"`

	connectionSecret
}

type connectionSecret struct {
	AccessKeyID     string `json:"access_key_id,omitempty"`
	AccessKeySecret string `json:"access_key_secret,omitempty"`
	SessionToken    string `json:"session_token,omitempty"`
	Password        string `json:"password,omitempty"`
}

// destination is where the secret is sent. It is authenticated together with
// the ciphertext: a stored secret cannot be redirected to another server.
func (c Connection) destination() string {
	raw, _ := json.Marshal([]any{c.Kind, c.ID, c.Provider, c.Host, c.Port, c.Username, c.TLS})
	return string(raw)
}

func (c Connection) account() CloudAccount {
	return CloudAccount{ID: c.ID, Name: c.Name, Provider: c.Provider, Regions: c.Regions, Disabled: c.Disabled,
		AccessKeyID: c.AccessKeyID, AccessKeySecret: c.AccessKeySecret, SessionToken: c.SessionToken}
}

func (c Connection) source() AssetSource {
	return AssetSource{ID: c.ID, Name: c.Name, Type: c.Kind, Host: c.Host, Port: c.Port, Database: c.Database, Username: c.Username,
		Password: c.Password, TLS: c.TLS, Scan: c.Scan, Import: c.Import, Disabled: c.Disabled, Queries: c.Queries}
}

func (s *Service) secretCipher(create bool) (cipher.AEAD, error) {
	path := filepath.Join(filepath.Dir(s.accountsPath), SecretKeyFileName)
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		if !create {
			return nil, errSecretBroken
		}
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return nil, fmt.Errorf("无法创建 %s：%w", SecretKeyFileName, err)
		}
		_, err = f.WriteString(hex.EncodeToString(key) + "\n")
		if err := errors.Join(err, f.Sync(), f.Close()); err != nil {
			_ = os.Remove(path)
			return nil, err
		}
		return newGCM(key)
	}
	if err != nil {
		return nil, err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s 其他用户可读，请执行 chmod 600", SecretKeyFileName)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	key, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(key) != 32 {
		return nil, fmt.Errorf("%s 内容无效", SecretKeyFileName)
	}
	return newGCM(key)
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func (s *Service) seal(c Connection) (string, error) {
	gcm, err := s.secretCipher(true)
	if err != nil {
		return "", err
	}
	plain, err := json.Marshal(c.connectionSecret)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(gcm.Seal(nonce, nonce, plain, []byte(c.destination()))), nil
}

func (s *Service) unseal(c *Connection, sealed string) error {
	gcm, err := s.secretCipher(false)
	if err != nil {
		return err
	}
	raw, err := base64.StdEncoding.DecodeString(sealed)
	if err != nil || len(raw) < gcm.NonceSize() {
		return errSecretBroken
	}
	plain, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], []byte(c.destination()))
	if err != nil || json.Unmarshal(plain, &c.connectionSecret) != nil {
		return errSecretBroken
	}
	return nil
}

// Connections lists what was entered in the UI, without secrets.
func (s *Service) Connections() ([]Connection, error) {
	rows, err := s.db.ListSurfaceConnections()
	if err != nil {
		return nil, err
	}
	out := []Connection{}
	for _, row := range rows {
		var c Connection
		if err := json.Unmarshal([]byte(row.ConfigJSON), &c); err != nil {
			return nil, err
		}
		c.ID, c.connectionSecret = row.ID, connectionSecret{}
		out = append(out, c)
	}
	return out, nil
}

// openConnections returns the enabled connections of a kind with their secrets.
func (s *Service) openConnections(kind string) ([]Connection, error) {
	rows, err := s.db.ListSurfaceConnections()
	if err != nil {
		return nil, err
	}
	out := []Connection{}
	for _, row := range rows {
		var c Connection
		if err := json.Unmarshal([]byte(row.ConfigJSON), &c); err != nil {
			return nil, err
		}
		c.ID = row.ID
		if c.Kind != kind || c.Disabled {
			continue
		}
		if err := s.unseal(&c, row.Secret); err != nil {
			return nil, fmt.Errorf("%s：%w", c.Name, err)
		}
		out = append(out, c)
	}
	return out, nil
}

// loadAccounts merges the accounts file with the ones entered in the UI.
func (s *Service) loadAccounts() ([]CloudAccount, error) {
	accounts, err := LoadAccounts(s.accountsPath)
	if err != nil {
		return nil, err
	}
	managed, err := s.openConnections(ConnectionCloud)
	if err != nil {
		return nil, err
	}
	for _, c := range managed {
		if slices.ContainsFunc(accounts, func(a CloudAccount) bool { return a.ID == c.ID }) {
			return nil, fmt.Errorf("云账号 id 重复：%s", c.ID)
		}
		a := c.account()
		a.managed = true
		accounts = append(accounts, a)
	}
	return accounts, nil
}

func (s *Service) loadSources() ([]AssetSource, error) {
	sources, err := LoadSources(s.sourcesPath)
	if err != nil {
		return nil, err
	}
	managed, err := s.openConnections(ConnectionMySQL)
	if err != nil {
		return nil, err
	}
	for _, c := range managed {
		if slices.ContainsFunc(sources, func(a AssetSource) bool { return a.ID == c.ID }) {
			return nil, fmt.Errorf("数据源 id 重复：%s", c.ID)
		}
		src := c.source()
		src.managed = true
		sources = append(sources, src)
	}
	return sources, nil
}

// SaveConnection creates (empty id) or updates a connection. On update, empty
// secret fields keep the stored secret as long as its destination is the same.
func (s *Service) SaveConnection(id string, c Connection) (*Connection, error) {
	s.connections.Lock()
	defer s.connections.Unlock()
	for _, p := range []*string{&c.Name, &c.Provider, &c.Host, &c.Database, &c.Username, &c.AccessKeyID, &c.AccessKeySecret, &c.SessionToken} {
		*p = strings.TrimSpace(*p)
	}
	if c.Name == "" || len([]rune(c.Name)) > 100 {
		return nil, InputError{"名称必填，最长 100 个字"}
	}
	var stored *database.SurfaceConnection
	if id == "" {
		suffix := make([]byte, 4)
		if _, err := rand.Read(suffix); err != nil {
			return nil, err
		}
		c.ID = ConnectionMySQL
		if c.Kind == ConnectionCloud {
			c.ID = strings.ToLower(c.Provider)
		}
		c.ID += "-" + hex.EncodeToString(suffix)
	} else {
		rows, err := s.db.ListSurfaceConnections()
		if err != nil {
			return nil, err
		}
		i := slices.IndexFunc(rows, func(r database.SurfaceConnection) bool { return r.ID == id })
		if i < 0 {
			return nil, ErrConnectionNotFound
		}
		stored, c.ID = &rows[i], id
	}

	// Drop the fields of the other kind, so that nothing unchecked is stored.
	var old Connection
	if stored != nil {
		if err := json.Unmarshal([]byte(stored.ConfigJSON), &old); err != nil {
			return nil, err
		}
		old.ID = id
		if c.Kind != old.Kind || (c.Kind == ConnectionCloud && c.Provider != old.Provider) {
			return nil, InputError{"类型和云厂商不能修改，请新建一个"}
		}
	}
	keep := false
	switch c.Kind {
	case ConnectionCloud:
		c = Connection{ID: c.ID, Kind: c.Kind, Name: c.Name, Disabled: c.Disabled, Provider: c.Provider, Regions: c.Regions,
			connectionSecret: connectionSecret{AccessKeyID: c.AccessKeyID, AccessKeySecret: c.AccessKeySecret, SessionToken: c.SessionToken}}
		keep = stored != nil && c.connectionSecret == connectionSecret{}
		c.KeyHint = old.KeyHint
		probe := c.account()
		if keep {
			probe.AccessKeyID, probe.AccessKeySecret = "kept", "kept"
		} else {
			c.KeyHint = maskKey(c.AccessKeyID)
		}
		probe.Disabled = false
		if err := checkAccount(&probe); err != nil {
			return nil, InputError{err.Error()}
		}
	case ConnectionMySQL:
		c = Connection{ID: c.ID, Kind: c.Kind, Name: c.Name, Disabled: c.Disabled, Host: c.Host, Port: c.Port, Database: c.Database, Username: c.Username,
			TLS: c.TLS, Scan: c.Scan, Import: c.Import, Queries: c.Queries, connectionSecret: connectionSecret{Password: c.Password}}
		if c.Port == 0 {
			c.Port = 3306
		}
		if c.TLS == "" {
			c.TLS = "required"
		}
		if !hostPattern.MatchString(c.Host) || c.Port < 1 || c.Port > 65535 {
			return nil, InputError{"主机或端口无效，主机只填 IP 或域名"}
		}
		if len(c.Queries) > 10 {
			return nil, InputError{"最多 10 条查询"}
		}
		keep = stored != nil && c.Password == ""
		if keep && c.destination() != old.destination() {
			return nil, InputError{"修改了主机、端口、用户名或 TLS，请重新输入密码"}
		}
		probe := c.source()
		if keep {
			probe.Password = "kept"
		}
		if err := checkSource(&probe); err != nil {
			return nil, InputError{err.Error()}
		}
	default:
		return nil, InputError{"类型无效"}
	}

	row := database.SurfaceConnection{ID: c.ID, CreatedAt: time.Now()}
	if keep {
		row.Secret, row.CreatedAt = stored.Secret, stored.CreatedAt
	} else {
		if stored != nil {
			row.CreatedAt = stored.CreatedAt
		}
		sealed, err := s.seal(c)
		if err != nil {
			return nil, err
		}
		row.Secret = sealed
	}
	c.connectionSecret = connectionSecret{}
	raw, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	row.ConfigJSON = string(raw)
	if err := s.db.SaveSurfaceConnection(row); err != nil {
		return nil, err
	}
	return &c, nil
}

// DeleteConnection forgets the credentials. Synced data stays until it is purged.
func (s *Service) DeleteConnection(id string) error {
	s.connections.Lock()
	defer s.connections.Unlock()
	found, err := s.db.DeleteSurfaceConnection(id)
	if err == nil && !found {
		return ErrConnectionNotFound
	}
	return err
}

func maskKey(key string) string {
	if len(key) < 12 {
		return "****"
	}
	return key[:4] + "****" + key[len(key)-4:]
}

// AccountTest reports what a cloud account would deliver, without storing it.
type AccountTest struct {
	Resources int            `json:"resources"`
	PublicIPs int            `json:"public_ips"`
	Domains   int            `json:"domains"`
	Types     map[string]int `json:"types"`
	Warnings  []string       `json:"warnings"`
}

func (s *Service) TestAccount(ctx context.Context, id string) (*AccountTest, error) {
	accounts, err := s.loadAccounts()
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(accounts, func(a CloudAccount) bool { return a.ID == id })
	if i < 0 {
		return nil, ErrSourceNotFound
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	inv, err := SyncAccount(ctx, accounts[i], s.transport)
	if err != nil {
		return nil, InputError{describeCloudError(err)}
	}
	out := &AccountTest{Resources: len(inv.Resources), Types: map[string]int{}, Warnings: append([]string{}, inv.Warnings...)}
	ips, domains := map[string]bool{}, map[string]bool{}
	for _, r := range inv.Resources {
		out.Types[r.Type]++
		for _, ip := range r.PublicIPs {
			ips[ip] = true
		}
		if r.Domain != "" {
			domains[r.Domain] = true
		}
	}
	out.PublicIPs, out.Domains = len(ips), len(domains)
	return out, nil
}

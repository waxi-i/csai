package attacksurface

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"csai/internal/database"

	"go.uber.org/zap"
)

func TestConnections(t *testing.T) {
	dir := t.TempDir()
	db, err := database.NewDB(filepath.Join(dir, "c.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	s := NewService(db, filepath.Join(dir, "config.yaml"), zap.NewNop())
	defer s.Close()
	rejected := func(id string, c Connection, what string) {
		t.Helper()
		var input InputError
		if _, err := s.SaveConnection(id, c); !errors.As(err, &input) {
			t.Errorf("%s: err = %v", what, err)
		}
	}

	source := Connection{Kind: ConnectionMySQL, Name: "cmdb", Host: "db.example.com", Database: "resource", Username: "ro", Queries: []SourceQuery{{"cloud", "SELECT 1"}}}
	rejected("", source, "missing password")
	source.Password = " p@ss-secret "
	bad := source
	bad.Host = "db.example.com/x?allowAllFiles=true"
	rejected("", bad, "host with extras")
	bad = source
	bad.Queries = []SourceQuery{{"cloud", "SELECT * FROM t INTO OUTFILE '/tmp/x'"}}
	rejected("", bad, "write to file")
	saved, err := s.SaveConnection("", source)
	if err != nil {
		t.Fatal(err)
	}
	account := Connection{Kind: ConnectionCloud, Name: "prod", Provider: ProviderAWS, Regions: []string{"us-east-1"}}
	account.AccessKeyID, account.AccessKeySecret = "AKIAEXAMPLE123456", "cloud-secret"
	cloud, err := s.SaveConnection("", account)
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(filepath.Join(dir, SecretKeyFileName)); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("key file: %v %v", info, err)
	}

	// Neither the API nor the database shows a secret.
	list, err := s.Connections()
	if err != nil || len(list) != 2 {
		t.Fatalf("list=%v err=%v", list, err)
	}
	rows, _ := db.ListSurfaceConnections()
	shown, _ := json.Marshal([]any{list, rows, saved, cloud})
	for _, secret := range []string{"p@ss", "cloud-secret", "AKIAEXAMPLE123456"} {
		if strings.Contains(string(shown), secret) {
			t.Errorf("%s leaks: %s", secret, shown)
		}
	}
	if list[1].KeyHint != "AKIA****3456" {
		t.Errorf("hint = %s", list[1].KeyHint)
	}
	sources, err := s.loadSources()
	if err != nil || len(sources) != 1 || sources[0].Password != " p@ss-secret " || sources[0].TLS != "required" || sources[0].Port != 3306 {
		t.Fatalf("sources=%+v err=%v", sources, err)
	}

	// A kept password may not travel to another server.
	edit := *saved
	edit.Name, edit.Scan = "renamed", true
	if _, err := s.SaveConnection(saved.ID, edit); err != nil {
		t.Fatal(err)
	}
	if sources, err = s.loadSources(); err != nil || sources[0].Password != " p@ss-secret " || !sources[0].Scan {
		t.Fatalf("sources=%+v err=%v", sources, err)
	}
	for name, change := range map[string]func(*Connection){
		"host": func(c *Connection) { c.Host = "evil.example.com" }, "port": func(c *Connection) { c.Port = 3307 },
		"user": func(c *Connection) { c.Username = "x" }, "tls": func(c *Connection) { c.TLS = "off" },
	} {
		moved := edit
		change(&moved)
		rejected(saved.ID, moved, name)
	}
	half := *cloud
	half.AccessKeyID = "AKIAOTHER1234567"
	rejected(cloud.ID, half, "key id without secret")
	half = *cloud
	half.Provider = ProviderAliyun
	rejected(cloud.ID, half, "provider change")
	if _, err := s.SaveConnection("mysql-none", edit); !errors.Is(err, ErrConnectionNotFound) {
		t.Errorf("unknown id: %v", err)
	}

	// Environment variables of the server cannot be read through the form.
	t.Setenv("CSAI_TEST_SECRET", "server-secret")
	env := account
	env.AccessKeyID, env.AccessKeySecret = "${CSAI_TEST_SECRET}", "${CSAI_TEST_SECRET}"
	if _, err := s.SaveConnection(cloud.ID, env); err != nil {
		t.Fatal(err)
	}
	if accounts, err := s.loadAccounts(); err != nil || accounts[0].AccessKeyID != "${CSAI_TEST_SECRET}" {
		t.Errorf("accounts=%+v err=%v", accounts, err)
	}

	// A redirected row, and a lost key file, fail closed; the list still works.
	if _, err := db.Exec(`UPDATE attack_surface_connections SET config_json=replace(config_json,'db.example.com','evil.example.com') WHERE id=?`, saved.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.loadSources(); !errors.Is(err, errSecretBroken) {
		t.Errorf("tampered: %v", err)
	}
	if err := os.Remove(filepath.Join(dir, SecretKeyFileName)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.loadAccounts(); !errors.Is(err, errSecretBroken) {
		t.Errorf("lost key: %v", err)
	}
	if list, err = s.Connections(); err != nil || len(list) != 2 {
		t.Errorf("list=%v err=%v", list, err)
	}

	for _, id := range []string{saved.ID, cloud.ID} {
		if err := s.DeleteConnection(id); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.DeleteConnection(saved.ID); !errors.Is(err, ErrConnectionNotFound) {
		t.Errorf("second delete: %v", err)
	}
}

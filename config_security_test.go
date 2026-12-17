package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAuthenticationConfigPermissions(t *testing.T) {
	for _, key := range []string{"password secret", "tcp-ao-key secret"} {
		p := filepath.Join(t.TempDir(), "sancak.conf")
		config := "local-as 64512\nrouter-id 192.0.2.1\nannounce 198.51.100.0/24\nneighbor 192.0.2.2 {\n remote-as 64513\n " + key + "\n}\n"
		if e := os.WriteFile(p, []byte(config), 0644); e != nil {
			t.Fatal(e)
		}
		if _, e := loadConfig(p); e == nil {
			t.Fatal("accepted readable authentication config")
		}
		if e := os.Chmod(p, 0640); e != nil {
			t.Fatal(e)
		}
		if _, e := loadConfig(p); e != nil {
			t.Fatalf("rejected secure config: %v", e)
		}
	}
}

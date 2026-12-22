//go:build !scanner

package subcmds

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/google/subcommands"

	"github.com/future-architect/vuls/config"
	"github.com/future-architect/vuls/constant"
	"github.com/future-architect/vuls/models"
)

func TestVexApplyCmd_Execute(t *testing.T) {
	conf := config.Conf
	defer func() { config.Conf = conf }()

	root := t.TempDir()
	dir := filepath.Join(root, "2026-12-22T13-00-00+0900")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	before := make(map[string][]byte)
	for _, name := range []string{"web", "db"} {
		bs, err := json.Marshal(models.ScanResult{
			JSONVersion: models.JSONVersion,
			ServerName:  name,
			Family:      constant.Debian,
			Release:     "13",
			Packages:    models.Packages{"bash": {Name: "bash", Version: "5.2.37-2"}},
			ScannedCves: models.VulnInfos{
				"CVE-2025-0001": {CveID: "CVE-2025-0001", AffectedPackages: models.PackageFixStatuses{{Name: "bash"}}},
				"CVE-2025-0002": {CveID: "CVE-2025-0002", AffectedPackages: models.PackageFixStatuses{{Name: "bash"}}},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		before[name] = bs
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("%s.json", name)), bs, 0600); err != nil {
			t.Fatal(err)
		}
	}
	doc := filepath.Join(root, "web.vex.json")
	if err := os.WriteFile(doc, []byte(`{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://example.com/web","timestamp":"2026-12-22T04:30:00Z","statements":[{"vulnerability":{"name":"CVE-2025-0001"},"products":[{"@id":"tag:vuls.io,2026:server:web","subcomponents":[{"@id":"pkg:deb/debian/bash@5.2.37-2"}]}],"status":"not_affected"}]}`), 0600); err != nil {
		t.Fatal(err)
	}

	p := &VexApplyCmd{}
	f := flag.NewFlagSet("vex-apply", flag.ContinueOnError)
	p.SetFlags(f)
	if err := f.Parse([]string{"-vex", doc, "-results-dir", root, "-log-dir", root, "-quiet"}); err != nil {
		t.Fatal(err)
	}
	if got := p.Execute(t.Context(), f); got != subcommands.ExitSuccess {
		t.Fatalf("Execute() = %v", got)
	}

	db, err := os.ReadFile(filepath.Join(dir, "db.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(db, before["db"]) {
		t.Error("the result nothing was removed from is rewritten")
	}
	bs, err := os.ReadFile(filepath.Join(dir, "web.json"))
	if err != nil {
		t.Fatal(err)
	}
	var web models.ScanResult
	if err := json.Unmarshal(bs, &web); err != nil {
		t.Fatal(err)
	}
	if _, ok := web.ScannedCves["CVE-2025-0002"]; !ok || len(web.ScannedCves) != 1 {
		t.Errorf("ScannedCves = %v", web.ScannedCves)
	}
	if len(web.AppliedVEX) != 1 || web.AppliedVEX[0].File != "web.vex.json" || !reflect.DeepEqual(web.AppliedVEX[0].RemovedCveIDs, []string{"CVE-2025-0001"}) {
		t.Errorf("AppliedVEX = %+v", web.AppliedVEX)
	}
}

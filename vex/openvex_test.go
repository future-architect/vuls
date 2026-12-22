package vex

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/future-architect/vuls/constant"
	"github.com/future-architect/vuls/models"
)

const (
	image   = "pkg:deb/ubuntu/linux-image-6.8.0-45-generic@6.8.0-45.45?distro=24.04&arch=amd64"
	modules = "pkg:deb/ubuntu/linux-modules-6.8.0-45-generic@6.8.0-45.45?distro=24.04&arch=amd64"
)

func at(s string) *time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return &t
}

func statement(cve, status string, ts *time.Time, server string, purls ...string) Statement {
	var s Statement
	s.Vulnerability.Name = cve
	s.Status = status
	s.Timestamp = ts
	if server != "" {
		prod := Product{Component: Component{ID: fmt.Sprintf("%s%s", ServerIDPrefix, server)}}
		for _, p := range purls {
			prod.Subcomponents = append(prod.Subcomponents, Component{ID: p})
		}
		s.Products = []Product{prod}
		return s
	}
	for _, p := range purls {
		s.Products = append(s.Products, Product{Component: Component{ID: p}})
	}
	return s
}

func newResult() models.ScanResult {
	pkg := func(name string) models.Package {
		// The Debian scanner records no arch.
		return models.Package{Name: name, Version: "6.8.0-45.45"}
	}
	return models.ScanResult{
		ServerName:    "web",
		Family:        constant.Ubuntu,
		Release:       "24.04",
		RunningKernel: models.Kernel{Release: "6.8.0-45-generic"},
		Packages: models.Packages{
			"linux-image-6.8.0-45-generic":   pkg("linux-image-6.8.0-45-generic"),
			"linux-modules-6.8.0-45-generic": pkg("linux-modules-6.8.0-45-generic"),
			"linux-libc-dev":                 pkg("linux-libc-dev"),
		},
		ScannedCves: models.VulnInfos{
			"CVE-2025-0001": {CveID: "CVE-2025-0001", AffectedPackages: models.PackageFixStatuses{{Name: "linux-image-6.8.0-45-generic"}, {Name: "linux-modules-6.8.0-45-generic"}}},
			"CVE-2025-0002": {CveID: "CVE-2025-0002", AffectedPackages: models.PackageFixStatuses{{Name: "linux-image-6.8.0-45-generic"}, {Name: "linux-libc-dev"}}},
			"CVE-2025-0003": {CveID: "CVE-2025-0003", AffectedPackages: models.PackageFixStatuses{{Name: "linux-image-6.8.0-45-generic"}}},
		},
	}
}

func TestApply(t *testing.T) {
	all := []string{"CVE-2025-0001", "CVE-2025-0002", "CVE-2025-0003"}
	tests := []struct {
		name string
		docs []Document
		want []string // CVEs left
	}{
		{
			name: "every package ruled out",
			docs: []Document{{Statements: []Statement{statement("CVE-2025-0001", StatusNotAffected, nil, "web", image, modules)}}},
			want: []string{"CVE-2025-0002", "CVE-2025-0003"},
		},
		{
			name: "one package of two ruled out",
			docs: []Document{{Statements: []Statement{statement("CVE-2025-0001", StatusNotAffected, nil, "", image)}}},
			want: all,
		},
		{
			name: "also detected in a package no statement names",
			docs: []Document{{Statements: []Statement{statement("CVE-2025-0002", StatusNotAffected, nil, "", image)}}},
			want: all,
		},
		{
			name: "another server",
			docs: []Document{{Statements: []Statement{statement("CVE-2025-0003", StatusNotAffected, nil, "db", image)}}},
			want: all,
		},
		{
			name: "this server and another",
			docs: []Document{{Statements: []Statement{func() Statement {
				s := statement("CVE-2025-0003", StatusNotAffected, nil, "db", image)
				s.Products = append(s.Products, statement("CVE-2025-0003", StatusNotAffected, nil, "web", image).Products...)
				return s
			}()}}},
			want: []string{"CVE-2025-0001", "CVE-2025-0002"},
		},
		{
			name: "this server without a package",
			docs: []Document{{Statements: []Statement{statement("CVE-2025-0003", StatusNotAffected, nil, "web")}}},
			want: all,
		},
		{
			name: "the package in a product that is not a server",
			docs: []Document{{Statements: []Statement{func() Statement {
				s := statement("CVE-2025-0003", StatusNotAffected, nil, "web", image)
				s.Products[0].ID = "pkg:oci/app@sha256%3A0123"
				return s
			}()}}},
			want: all,
		},
		{
			name: "another version",
			docs: []Document{{Statements: []Statement{statement("CVE-2025-0003", StatusNotAffected, nil, "", "pkg:deb/ubuntu/linux-image-6.8.0-45-generic@6.8.0-45.44")}}},
			want: all,
		},
		{
			name: "another distro",
			docs: []Document{{Statements: []Statement{statement("CVE-2025-0003", StatusNotAffected, nil, "", "pkg:deb/ubuntu/linux-image-6.8.0-45-generic@6.8.0-45.45?distro=22.04")}}},
			want: all,
		},
		{
			name: "purl without qualifiers",
			docs: []Document{{Statements: []Statement{statement("CVE-2025-0003", StatusNotAffected, nil, "", "pkg:deb/ubuntu/linux-image-6.8.0-45-generic@6.8.0-45.45")}}},
			want: []string{"CVE-2025-0001", "CVE-2025-0002"},
		},
		{
			name: "affected",
			docs: []Document{{Statements: []Statement{statement("CVE-2025-0003", "affected", nil, "", image)}}},
			want: all,
		},
		{
			name: "a later affected statement wins",
			docs: []Document{
				{Statements: []Statement{statement("CVE-2025-0003", StatusNotAffected, at("2026-12-01T00:00:00Z"), "", image)}},
				{Statements: []Statement{statement("CVE-2025-0003", "affected", at("2026-12-02T00:00:00Z"), "", image)}},
			},
			want: all,
		},
		{
			name: "a later not_affected statement wins, dated by its document",
			docs: []Document{
				{Statements: []Statement{statement("CVE-2025-0003", "under_investigation", at("2026-12-01T00:00:00Z"), "", image)}},
				{Timestamp: at("2026-12-02T00:00:00Z"), Statements: []Statement{statement("CVE-2025-0003", StatusNotAffected, nil, "", image)}},
			},
			want: []string{"CVE-2025-0001", "CVE-2025-0002"},
		},
		{
			name: "the latest statements disagree",
			docs: []Document{{Statements: []Statement{
				statement("CVE-2025-0003", StatusNotAffected, at("2026-12-01T00:00:00Z"), "", image),
				statement("CVE-2025-0003", "affected", at("2026-12-01T00:00:00Z"), "", image),
			}}},
			want: all,
		},
		{
			name: "matched through an alias",
			docs: []Document{{Statements: []Statement{func() Statement {
				s := statement("GHSA-xxxx", StatusNotAffected, nil, "", image)
				s.Vulnerability.Aliases = []string{"CVE-2025-0003"}
				return s
			}()}}},
			want: []string{"CVE-2025-0001", "CVE-2025-0002"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := newResult()
			Apply(&r, tt.docs)
			got := make([]string, 0, len(r.ScannedCves))
			for id := range r.ScannedCves {
				got = append(got, id)
			}
			slices.Sort(got)
			if !slices.Equal(got, tt.want) {
				t.Errorf("left = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestNamesPackageRPM(t *testing.T) {
	pkg := models.Package{Name: "kernel-core", Version: "5.14.0", Release: "570.el9", Arch: "x86_64"}
	for purl, want := range map[string]bool{
		"pkg:rpm/redhat/kernel-core@5.14.0-570.el9?distro=9.5&arch=x86_64": true,
		"pkg:rpm/redhat/kernel-core@5.14.0-570.el9":                        true,
		"pkg:rpm/redhat/kernel-core@5.14.0-570.el9?arch=aarch64":           false,
		"pkg:rpm/rocky/kernel-core@5.14.0-570.el9":                         false,
		"pkg:deb/redhat/kernel-core@5.14.0-570.el9":                        false,
		"pkg:rpm/redhat/kernel-core@5.14.0-570.el9?epoch=0":                true,
		"pkg:rpm/redhat/kernel-core@5.14.0-570.el9?epoch=1":                false,
	} {
		if got := namesPackage(Component{ID: purl}, constant.RedHat, "9.5", pkg); got != want {
			t.Errorf("namesPackage(%q) = %v, want %v", purl, got, want)
		}
	}
}

func TestNamesPackageMixedCase(t *testing.T) {
	pkg := models.Package{Name: "linux-image-6.6.87.2-microsoft-standard-WSL2", Version: "6.6.87.2-1", Arch: "amd64"}
	if !namesPackage(Component{ID: "pkg:deb/ubuntu/linux-image-6.6.87.2-microsoft-standard-WSL2@6.6.87.2-1?arch=amd64&distro=24.04"}, constant.Ubuntu, "24.04", pkg) {
		t.Error("a deb name in mixed case does not match")
	}
	rpm := models.Package{Name: "Kernel-core", Version: "5.14.0", Release: "570.el9"}
	if namesPackage(Component{ID: "pkg:rpm/redhat/kernel-core@5.14.0-570.el9"}, constant.RedHat, "9.5", rpm) {
		t.Error("an rpm name matches in another case")
	}
}

func TestNamesPackageEpoch(t *testing.T) {
	pkg := models.Package{Name: "e2fsprogs", Version: "1:1.46.5", Release: "5.el9", Arch: "x86_64"}
	for purl, want := range map[string]bool{
		"pkg:rpm/redhat/e2fsprogs@1:1.46.5-5.el9":         true,
		"pkg:rpm/redhat/e2fsprogs@1.46.5-5.el9?epoch=1":   true,
		"pkg:rpm/redhat/e2fsprogs@1.46.5-5.el9?epoch=2":   false,
		"pkg:rpm/redhat/e2fsprogs@1.46.5-5.el9":           false,
		"pkg:rpm/redhat/e2fsprogs@1:1.46.5-5.el9?epoch=1": false,
	} {
		if got := namesPackage(Component{ID: purl}, constant.RedHat, "9.5", pkg); got != want {
			t.Errorf("namesPackage(%q) = %v, want %v", purl, got, want)
		}
	}
}

func TestNamesPackagePurlIdentifier(t *testing.T) {
	pkg := models.Package{Name: "kernel-core", Version: "5.14.0", Release: "570.el9", Arch: "x86_64"}
	c := Component{ID: "https://example.com/products/kernel-core", Identifiers: map[string]string{"purl": "pkg:rpm/redhat/kernel-core@5.14.0-570.el9"}}
	if !namesPackage(c, constant.RedHat, "9.5", pkg) {
		t.Error("a purl identifier does not match")
	}
}

func TestApplyKept(t *testing.T) {
	r := newResult()
	v := r.ScannedCves["CVE-2025-0003"]
	v.LibraryFixedIns = models.LibraryFixedIns{{Key: "gomod", Name: "example.com/foo", Path: "go.sum"}}
	r.ScannedCves["CVE-2025-0003"] = v
	removed, kept := Apply(&r, []Document{{Statements: []Statement{
		statement("CVE-2025-0001", "affected", nil, "", image, modules),
		statement("CVE-2025-0002", StatusNotAffected, nil, "", image),
		statement("CVE-2025-0003", StatusNotAffected, nil, "", image),
	}}})
	if len(removed) != 0 {
		t.Errorf("removed = %v, want none", removed)
	}
	want := []Kept{
		{CveID: "CVE-2025-0001", Reason: "the latest statement naming linux-image-6.8.0-45-generic is affected"},
		{CveID: "CVE-2025-0002", Reason: "no statement names linux-libc-dev"},
		{CveID: "CVE-2025-0003", Reason: "also detected outside OS packages"},
	}
	if !slices.Equal(kept, want) {
		t.Errorf("kept = %v, want %v", kept, want)
	}
}

func TestApplyKeptIgnoresOtherHosts(t *testing.T) {
	r := newResult()
	removed, kept := Apply(&r, []Document{{Statements: []Statement{statement("CVE-2025-0003", StatusNotAffected, nil, "db", image)}}})
	if len(removed) != 0 || len(kept) != 0 {
		t.Errorf("removed = %v, kept = %v, want neither", removed, kept)
	}
}

func TestApplyKeptUnnamed(t *testing.T) {
	r := newResult()
	_, kept := Apply(&r, []Document{{Statements: []Statement{statement("CVE-2025-0003", StatusNotAffected, nil, "web", "pkg:deb/ubuntu/linux-image-6.8.0-45-generic@6.8.0-45.45?distro=ubuntu-24.04")}}})
	want := []Kept{{CveID: "CVE-2025-0003", Reason: "no statement names a package it was detected in (one names: pkg:deb/ubuntu/linux-image-6.8.0-45-generic@6.8.0-45.45?distro=ubuntu-24.04)"}}
	if !slices.Equal(kept, want) {
		t.Errorf("kept = %v, want %v", kept, want)
	}
}

func TestNamesPackageZeroEpoch(t *testing.T) {
	pkg := models.Package{Name: "foo", Version: "0:1.2-3"}
	for purl, want := range map[string]bool{
		"pkg:deb/debian/foo@1.2-3?epoch=0": true,
		"pkg:deb/debian/foo@0:1.2-3":       true,
		"pkg:deb/debian/foo@1.2-3":         false,
	} {
		if got := namesPackage(Component{ID: purl}, constant.Debian, "13", pkg); got != want {
			t.Errorf("namesPackage(%q) = %v, want %v", purl, got, want)
		}
	}
}

func TestApplyServerName(t *testing.T) {
	for _, tt := range []struct {
		name      string
		server    string
		container models.Container
		id        string
		want      bool
	}{
		{name: "escaped", server: "web server/1", id: "tag:vuls.io,2026:server:web%20server%2F1", want: true},
		{name: "container", server: "web", container: models.Container{ContainerID: "0123", Name: "app"}, id: "tag:vuls.io,2026:server:app@web", want: true},
		{name: "server of a container", server: "web", container: models.Container{ContainerID: "0123", Name: "app"}, id: "tag:vuls.io,2026:server:web"},
		{name: "broken escape", server: "web%", id: "tag:vuls.io,2026:server:web%"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := newResult()
			r.ServerName, r.Container = tt.server, tt.container
			s := statement("CVE-2025-0003", StatusNotAffected, nil, "web", image)
			s.Products[0].ID = tt.id
			removed, _ := Apply(&r, []Document{{Statements: []Statement{s}}})
			if got := len(removed) == 1; got != tt.want {
				t.Errorf("removed = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestApplyRecordsDocuments(t *testing.T) {
	docs := []Document{
		{File: "image.json", SHA256: "aa", ID: "https://example.com/image", Timestamp: at("2026-12-01T00:00:00Z"), Statements: []Statement{
			statement("CVE-2025-0003", StatusNotAffected, nil, "", image),
			statement("CVE-2025-0001", StatusNotAffected, nil, "", image),
		}},
		{File: "unused.json", SHA256: "bb", ID: "https://example.com/unused", Statements: []Statement{statement("CVE-2025-0002", StatusNotAffected, nil, "", image)}},
		{File: "modules.json", SHA256: "cc", ID: "https://example.com/modules", Statements: []Statement{statement("CVE-2025-0001", StatusNotAffected, nil, "", modules)}},
	}
	r := newResult()
	Apply(&r, docs)
	want := []models.AppliedVEX{
		{File: "image.json", SHA256: "aa", ID: "https://example.com/image", Timestamp: at("2026-12-01T00:00:00Z"), RemovedCveIDs: []string{"CVE-2025-0001", "CVE-2025-0003"}},
		{File: "modules.json", SHA256: "cc", ID: "https://example.com/modules", RemovedCveIDs: []string{"CVE-2025-0001"}},
	}
	if !reflect.DeepEqual(r.AppliedVEX, want) {
		t.Errorf("AppliedVEX = %+v, want %+v", r.AppliedVEX, want)
	}

	// A document applied again beside another adds to its entry.
	r = newResult()
	Apply(&r, docs[:1])
	Apply(&r, docs)
	if !reflect.DeepEqual(r.AppliedVEX, want) {
		t.Errorf("AppliedVEX after applying in turn = %+v, want %+v", r.AppliedVEX, want)
	}

	// Applying them again removes nothing more, and keeps the record.
	Apply(&r, docs)
	if !reflect.DeepEqual(r.AppliedVEX, want) {
		t.Errorf("AppliedVEX after applying again = %+v, want %+v", r.AppliedVEX, want)
	}
}

func TestLoadContext(t *testing.T) {
	for context, want := range map[string]bool{
		"https://openvex.dev/ns/v0.2.0":  true,
		"https://openvex.dev/ns/v0.20.0": false,
		"https://openvex.dev/ns":         false,
	} {
		path := filepath.Join(t.TempDir(), "vex.json")
		if err := os.WriteFile(path, fmt.Appendf(nil, `{"@context":%q}`, context), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); (err == nil) != want {
			t.Errorf("Load() of %s: error = %v", context, err)
		}
	}
}

func TestLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "web.vex.json")
	if err := os.WriteFile(path, []byte(`{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://example.com/vex","timestamp":"2026-12-01T00:00:00Z","statements":[{"vulnerability":{"name":"CVE-2025-0003"},"products":[{"@id":"tag:vuls.io,2026:server:web","subcomponents":[{"@id":"pkg:deb/debian/bash@5.2.37-2"}]}],"status":"not_affected"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	want := Document{
		Context:    "https://openvex.dev/ns/v0.2.0",
		ID:         "https://example.com/vex",
		Timestamp:  at("2026-12-01T00:00:00Z"),
		Statements: []Statement{statement("CVE-2025-0003", StatusNotAffected, nil, "web", "pkg:deb/debian/bash@5.2.37-2")},
		File:       "web.vex.json",
		SHA256:     "13f852aa4ff1bb493d7a5c6d47f9c91004403ed0f6f556c445ae575a00abafe4",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Load() = %+v, want %+v", got, want)
	}
}

func TestNamesPackageQualifiers(t *testing.T) {
	bash := models.Package{Name: "bash", Version: "5.2.37-2", Arch: "amd64", Repository: "trixie"}
	for _, tt := range []struct {
		purl string
		pkg  models.Package
		want bool
	}{
		{purl: "pkg:deb/debian/bash@5.2.37-2?arch=amd64&distro=13&repo=trixie", pkg: bash, want: true},
		{purl: "pkg:deb/debian/bash@5.2.37-2", pkg: bash, want: true},
		{purl: "pkg:deb/debian/bash@5.2.37-2?arch=arm64", pkg: bash},
		{purl: "pkg:deb/debian/bash@5.2.37-2?arch=arm64", pkg: models.Package{Name: "bash", Version: "5.2.37-2"}, want: true},
		{purl: "pkg:deb/debian/bash@5.2.37-2?distro=debian-13", pkg: bash},
		{purl: "pkg:deb/debian/bash@5.2.37-2?repo=sid", pkg: bash},
		{purl: "pkg:deb/debian/bash@5.2.37-2?repo=trixie", pkg: models.Package{Name: "bash", Version: "5.2.37-2"}},
		{purl: "pkg:deb/debian/bash@5.2.37-2?checksum=sha256:0123", pkg: bash},
		{purl: "pkg:deb/debian/bash@5.2.37-2#usr/bin/bash", pkg: bash},
		{purl: "pkg:deb/debian/bash", pkg: bash},
		{purl: "pkg:deb/debian/bash", pkg: models.Package{Name: "bash"}},
	} {
		if got := namesPackage(Component{ID: tt.purl}, constant.Debian, "13", tt.pkg); got != tt.want {
			t.Errorf("namesPackage(%s, %+v) = %v, want %v", tt.purl, tt.pkg, got, tt.want)
		}
	}
	const whole = "pkg:deb/debian/bash@5.2.37-2"
	for id, want := range map[string]bool{
		"https://example.com/bash":                true,
		"pkg:deb/debian/bash@5.2.37-2?arch=amd64": true,
		"pkg:deb/debian/bash@5.2.37-2?arch=arm64": false,
		"pkg:deb/debian/bash":                     false,
	} {
		if got := namesPackage(Component{ID: id, Identifiers: map[string]string{"purl": whole}}, constant.Debian, "13", bash); got != want {
			t.Errorf("namesPackage(%s with the purl identifier %s) = %v, want %v", id, whole, got, want)
		}
	}
}

func TestApplyKeptOutsideOSPackages(t *testing.T) {
	for name, set := range map[string]func(*models.VulnInfo){
		"library":   func(v *models.VulnInfo) { v.LibraryFixedIns = models.LibraryFixedIns{{Key: "gomod"}} },
		"CPE":       func(v *models.VulnInfo) { v.CpeURIs = []string{"cpe:/a:example:foo:1.0"} },
		"WordPress": func(v *models.VulnInfo) { v.WpPackageFixStats = models.WpPackageFixStats{{Name: "foo"}} },
		"GitHub":    func(v *models.VulnInfo) { v.GitHubSecurityAlerts = models.GitHubSecurityAlerts{{}} },
		"KB":        func(v *models.VulnInfo) { v.WindowsKBFixedIns = []string{"KB1"} },
	} {
		t.Run(name, func(t *testing.T) {
			r := newResult()
			v := r.ScannedCves["CVE-2025-0003"]
			set(&v)
			r.ScannedCves["CVE-2025-0003"] = v
			removed, kept := Apply(&r, []Document{{Statements: []Statement{statement("CVE-2025-0003", StatusNotAffected, nil, "", image)}}})
			if len(removed) != 0 || len(kept) != 1 || len(r.AppliedVEX) != 0 {
				t.Errorf("removed = %v, kept = %v, AppliedVEX = %v", removed, kept, r.AppliedVEX)
			}
		})
	}
}

func TestApplyPartOfPackage(t *testing.T) {
	for name, set := range map[string]func(*Product){
		"subcomponent": func(p *Product) { p.Subcomponents = []Component{{ID: "pkg:generic/zlib@1.3"}} },
		"hash":         func(p *Product) { p.Hashes = map[string]string{"sha-256": "0123"} },
	} {
		t.Run(name, func(t *testing.T) {
			r := newResult()
			s := statement("CVE-2025-0003", StatusNotAffected, nil, "", image)
			set(&s.Products[0])
			if removed, _ := Apply(&r, []Document{{Statements: []Statement{s}}}); len(removed) != 0 {
				t.Errorf("removed = %v", removed)
			}
		})
	}
}

func TestApplyServerHash(t *testing.T) {
	r := newResult()
	s := statement("CVE-2025-0003", StatusNotAffected, nil, "web", image)
	s.Products[0].Hashes = map[string]string{"sha-256": "0123"}
	if removed, _ := Apply(&r, []Document{{Statements: []Statement{s}}}); len(removed) != 0 {
		t.Errorf("removed = %v by a server with a hash", removed)
	}
}

func TestApplyServerPurlIdentifier(t *testing.T) {
	r := newResult()
	s := statement("CVE-2025-0003", StatusNotAffected, nil, "web")
	s.Products[0].Identifiers = map[string]string{"purl": image}
	if removed, _ := Apply(&r, []Document{{Statements: []Statement{s}}}); len(removed) != 0 {
		t.Errorf("removed = %v by a server without subcomponents", removed)
	}
}

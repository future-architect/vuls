package vex

import (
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
	for _, p := range purls {
		prod := Product{ID: p}
		if server != "" {
			prod.Identifiers = map[string]string{ServerIdentifier: server}
		}
		s.Products = append(s.Products, prod)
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
		if got := namesPackage(Product{ID: purl}, "web", constant.RedHat, "9.5", pkg); got != want {
			t.Errorf("namesPackage(%q) = %v, want %v", purl, got, want)
		}
	}
}

func TestNamesPackageMixedCase(t *testing.T) {
	pkg := models.Package{Name: "linux-image-6.6.87.2-microsoft-standard-WSL2", Version: "6.6.87.2-1", Arch: "amd64"}
	if !namesPackage(Product{ID: "pkg:deb/ubuntu/linux-image-6.6.87.2-microsoft-standard-WSL2@6.6.87.2-1?arch=amd64&distro=24.04"}, "web", constant.Ubuntu, "24.04", pkg) {
		t.Error("a deb name in mixed case does not match")
	}
	rpm := models.Package{Name: "Kernel-core", Version: "5.14.0", Release: "570.el9"}
	if namesPackage(Product{ID: "pkg:rpm/redhat/kernel-core@5.14.0-570.el9"}, "web", constant.RedHat, "9.5", rpm) {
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
		if got := namesPackage(Product{ID: purl}, "web", constant.RedHat, "9.5", pkg); got != want {
			t.Errorf("namesPackage(%q) = %v, want %v", purl, got, want)
		}
	}
}

func TestNamesPackagePurlIdentifier(t *testing.T) {
	pkg := models.Package{Name: "kernel-core", Version: "5.14.0", Release: "570.el9", Arch: "x86_64"}
	prod := Product{ID: "https://example.com/products/kernel-core", Identifiers: map[string]string{"purl": "pkg:rpm/redhat/kernel-core@5.14.0-570.el9"}}
	if !namesPackage(prod, "web", constant.RedHat, "9.5", pkg) {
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
	want := []Kept{{CveID: "CVE-2025-0003", Reason: "no statement names a package it was detected in (a product: pkg:deb/ubuntu/linux-image-6.8.0-45-generic@6.8.0-45.45?distro=ubuntu-24.04)"}}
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
		if got := namesPackage(Product{ID: purl}, "web", constant.Debian, "13", pkg); got != want {
			t.Errorf("namesPackage(%q) = %v, want %v", purl, got, want)
		}
	}
}

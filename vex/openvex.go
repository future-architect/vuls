// Package vex applies OpenVEX documents to scan results.
package vex

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/package-url/packageurl-go"
	"golang.org/x/xerrors"

	"github.com/future-architect/vuls/constant"
	"github.com/future-architect/vuls/models"
)

// Document is the part of an OpenVEX v0.2.0 document applying it needs.
type Document struct {
	Context    string      `json:"@context"`
	ID         string      `json:"@id"`
	Timestamp  *time.Time  `json:"timestamp,omitempty"`
	Statements []Statement `json:"statements"`
}

// Statement is an OpenVEX statement.
type Statement struct {
	Vulnerability struct {
		Name    string   `json:"name"`
		Aliases []string `json:"aliases,omitempty"`
	} `json:"vulnerability"`
	Timestamp       *time.Time `json:"timestamp,omitempty"`
	Products        []Product  `json:"products"`
	Status          string     `json:"status"`
	Justification   string     `json:"justification,omitempty"`
	ImpactStatement string     `json:"impact_statement,omitempty"`
}

// Product is an OpenVEX product.
type Product struct {
	ID          string            `json:"@id"`
	Identifiers map[string]string `json:"identifiers,omitempty"`
}

const (
	// StatusNotAffected is the status a statement needs to remove a CVE.
	StatusNotAffected = "not_affected"

	// ServerIdentifier is the identifier that, when a product has it, names
	// the server (or <container>@<server>) the statement is about.
	ServerIdentifier = "vuls:server"
)

// Load reads an OpenVEX document.
func Load(path string) (Document, error) {
	bs, err := os.ReadFile(path)
	if err != nil {
		return Document{}, xerrors.Errorf("Failed to read %s: %w", path, err)
	}
	var d Document
	if err := json.Unmarshal(bs, &d); err != nil {
		return Document{}, xerrors.Errorf("Failed to decode %s: %w", path, err)
	}
	if !strings.HasPrefix(d.Context, "https://openvex.dev/ns") {
		return Document{}, xerrors.Errorf("Unexpected @context of %s. expected: https://openvex.dev/ns/..., actual: %q", path, d.Context)
	}
	return d, nil
}

// Removed is a CVE Apply took out of a scan result, with, for each package it
// was detected in, the statement that ruled the package out.
type Removed struct {
	CveID      string
	Statements map[string]Statement // package name -> statement
}

// Apply removes from r.ScannedCves each CVE that the documents rule out for
// every package it was detected in.
//
// A package is ruled out for a CVE when, of the statements about that CVE (by
// name or alias) whose products name the package, the latest is not_affected.
// A product names a package by its purl, the form vuls's SBOM gives an OS
// package: pkg:<deb|rpm|apk>/<family>/<name>@<version>[-<release>], whose arch
// and distro qualifiers, when given, have to match too; and when it has a
// vuls:server identifier, the server has to match. Statements are ordered by
// their timestamp, or their document's, as OpenVEX orders them; when the
// latest ones disagree, the package is not ruled out.
func Apply(r *models.ScanResult, docs []Document) []Removed {
	server := r.ServerName
	if r.Container.Name != "" {
		server = fmt.Sprintf("%s@%s", r.Container.Name, r.ServerName)
	}

	byCVE := make(map[string][]datedStatement)
	for _, d := range docs {
		for _, s := range d.Statements {
			ts := s.Timestamp
			if ts == nil {
				ts = d.Timestamp
			}
			for _, id := range append([]string{s.Vulnerability.Name}, s.Vulnerability.Aliases...) {
				byCVE[id] = append(byCVE[id], datedStatement{Statement: s, ts: ts})
			}
		}
	}

	var removed []Removed
	for id, v := range r.ScannedCves {
		ss, ok := byCVE[id]
		if !ok || len(v.AffectedPackages) == 0 {
			continue
		}
		rm := Removed{CveID: id, Statements: make(map[string]Statement)}
		for _, p := range v.AffectedPackages {
			pkg, ok := r.Packages[p.Name]
			if !ok {
				break
			}
			s, ok := latest(ss, func(s Statement) bool {
				return slices.ContainsFunc(s.Products, func(prod Product) bool {
					return namesPackage(prod, server, r.Family, r.Release, pkg)
				})
			})
			if !ok || s.Status != StatusNotAffected {
				break
			}
			rm.Statements[p.Name] = s
		}
		if len(rm.Statements) != len(v.AffectedPackages) {
			continue
		}
		delete(r.ScannedCves, id)
		removed = append(removed, rm)
	}
	slices.SortFunc(removed, func(a, b Removed) int { return strings.Compare(a.CveID, b.CveID) })
	return removed
}

type datedStatement struct {
	Statement
	ts *time.Time
}

// latest returns the latest of ss that match, and false when none matches or
// the latest ones disagree on the status. A statement without a timestamp is
// older than one with.
func latest(ss []datedStatement, match func(Statement) bool) (Statement, bool) {
	var best []datedStatement
	for _, s := range ss {
		if !match(s.Statement) {
			continue
		}
		switch c := compareTime(s.ts, firstTS(best)); {
		case len(best) == 0 || c > 0:
			best = append(best[:0], s)
		case c == 0:
			best = append(best, s)
		}
	}
	if len(best) == 0 {
		return Statement{}, false
	}
	for _, s := range best[1:] {
		if s.Status != best[0].Status {
			return Statement{}, false
		}
	}
	return best[0].Statement, true
}

func firstTS(ss []datedStatement) *time.Time {
	if len(ss) == 0 {
		return nil
	}
	return ss[0].ts
}

func compareTime(a, b *time.Time) int {
	switch {
	case a == nil && b == nil:
		return 0
	case a == nil:
		return -1
	case b == nil:
		return +1
	default:
		return a.Compare(*b)
	}
}

// namesPackage reports whether prod names pkg of a host of family/release
// scanned as server.
func namesPackage(prod Product, server, family, release string, pkg models.Package) bool {
	if s, ok := prod.Identifiers[ServerIdentifier]; ok && s != server {
		return false
	}
	purl, err := packageurl.FromString(prod.ID)
	if err != nil {
		return false
	}
	if purl.Type != purlType(family) || purl.Namespace != family {
		return false
	}
	// The purl spec has deb and apk names lowercased (packageurl-go lowercases
	// them when parsing), while kernel releases such as
	// 6.6.87.2-microsoft-standard-WSL2 name packages in mixed case.
	switch purl.Type {
	case packageurl.TypeDebian, packageurl.TypeApk:
		if !strings.EqualFold(purl.Name, pkg.Name) {
			return false
		}
	default:
		if purl.Name != pkg.Name {
			return false
		}
	}
	version := pkg.Version
	if pkg.Release != "" {
		version = fmt.Sprintf("%s-%s", pkg.Version, pkg.Release)
	}
	if purl.Version != version {
		return false
	}
	q := purl.Qualifiers.Map()
	if a, ok := q["arch"]; ok && a != pkg.Arch {
		return false
	}
	if d, ok := q["distro"]; ok && d != release {
		return false
	}
	return true
}

// purlType is the purl type of the OS packages of family, as vuls's SBOM
// names them.
func purlType(family string) string {
	switch family {
	case constant.Alma, constant.Amazon, constant.CentOS, constant.Fedora, constant.OpenSUSE, constant.OpenSUSELeap, constant.Oracle, constant.RedHat, constant.Rocky, constant.SUSEEnterpriseDesktop, constant.SUSEEnterpriseServer:
		return packageurl.TypeRPM
	case constant.Alpine:
		return packageurl.TypeApk
	case constant.Debian, constant.Raspbian, constant.Ubuntu:
		return packageurl.TypeDebian
	default:
		return ""
	}
}

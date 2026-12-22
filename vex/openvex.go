// Package vex applies OpenVEX documents to scan results.
package vex

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/package-url/packageurl-go"
	"golang.org/x/xerrors"

	"github.com/future-architect/vuls/constant"
	"github.com/future-architect/vuls/models"
)

// Document is the part of an OpenVEX v0.2.0 document applying it needs, with
// the file Load read it from.
type Document struct {
	Context    string      `json:"@context"`
	ID         string      `json:"@id"`
	Timestamp  *time.Time  `json:"timestamp,omitempty"`
	Statements []Statement `json:"statements"`

	File   string `json:"-"` // base name
	SHA256 string `json:"-"`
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

// Component is an OpenVEX component: a product or a subcomponent of one.
type Component struct {
	ID          string            `json:"@id"`
	Identifiers map[string]string `json:"identifiers,omitempty"`
	Hashes      map[string]string `json:"hashes,omitempty"`
}

// Product is an OpenVEX product: a package, or a server with the packages as
// its subcomponents.
type Product struct {
	Component
	Subcomponents []Component `json:"subcomponents,omitempty"`
}

const (
	// StatusNotAffected is the status a statement needs to remove a CVE.
	StatusNotAffected = "not_affected"

	// ServerIDPrefix is what the @id of a product that is a server starts
	// with. The server name, or <container>@<server>, follows, escaped as a
	// URL path segment.
	ServerIDPrefix = "tag:vuls.io,2026:server:"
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
	if !strings.HasPrefix(d.Context, "https://openvex.dev/ns/v0.2.") {
		return Document{}, xerrors.Errorf("Unexpected @context of %s. expected: https://openvex.dev/ns/v0.2.x, actual: %q", path, d.Context)
	}
	sum := sha256.Sum256(bs)
	d.File, d.SHA256 = filepath.Base(path), hex.EncodeToString(sum[:])
	return d, nil
}

// Removed is a CVE Apply took out of a scan result, with, for each package it
// was detected in, the statement that ruled the package out.
type Removed struct {
	CveID      string
	Statements map[string]Statement // package name -> statement
}

// Kept is a CVE that Apply left in a scan result although statements about
// it are for this server (they name one of its packages, or are not limited to
// another server), with why.
type Kept struct {
	CveID  string
	Reason string
}

// Apply removes from r.ScannedCves each CVE that the documents rule out for
// every package it was detected in, records the documents that did in
// r.AppliedVEX, and returns the CVEs removed and the CVEs kept although
// statements about them are for this server.
//
// A CVE also detected outside OS packages (a library, a CPE, WordPress, a
// GitHub security alert, a Windows KB) is kept: the statements name OS
// packages only.
//
// A package is ruled out for a CVE when, of the statements about that CVE (by
// name or alias) that name the package, the latest is not_affected. A
// statement names a package by its purl, the form vuls's SBOM gives an OS
// package: pkg:<deb|rpm|apk>/<family>/<name>@[<epoch>:]<version>[-<release>],
// whose distro, repo and epoch qualifiers, and arch qualifier when the package
// has an arch, have to match too when given, and which has no others. The purl
// is the @id or the purl identifier of
//   - a product without subcomponents: the statement is then about the package
//     on every server, or
//   - a subcomponent of a product whose @id is ServerIDPrefix and a server:
//     the statement is then about the package on that server only.
//
// Statements are ordered by their timestamp, or their document's, as OpenVEX
// orders them; when the latest ones disagree, the package is not ruled out.
func Apply(r *models.ScanResult, docs []Document) ([]Removed, []Kept) {
	server := r.ServerName
	if r.Container.ContainerID != "" {
		server = fmt.Sprintf("%s@%s", r.Container.Name, r.ServerName)
	}

	byCVE := make(map[string][]datedStatement)
	for i, d := range docs {
		for _, s := range d.Statements {
			var comps []Component
			for _, p := range s.Products {
				name, ok := strings.CutPrefix(p.ID, ServerIDPrefix)
				if !ok {
					// With subcomponents, it is about those parts of the package.
					if len(p.Subcomponents) == 0 {
						comps = append(comps, p.Component)
					}
					continue
				}
				if n, err := url.PathUnescape(name); err != nil || n != server {
					continue
				}
				// Nothing confirms that the server is that build.
				if len(p.Hashes) > 0 {
					continue
				}
				if len(p.Subcomponents) == 0 {
					// It names no package. Keep it to say so in Kept.
					comps = append(comps, Component{ID: p.ID})
					continue
				}
				comps = append(comps, p.Subcomponents...)
			}
			if len(comps) == 0 {
				continue
			}
			ts := s.Timestamp
			if ts == nil {
				ts = d.Timestamp
			}
			for _, id := range append([]string{s.Vulnerability.Name}, s.Vulnerability.Aliases...) {
				byCVE[id] = append(byCVE[id], datedStatement{Statement: s, ts: ts, doc: i, comps: comps})
			}
		}
	}

	var (
		removed []Removed
		kept    []Kept
	)
	removedBy := make([][]string, len(docs))
	for id, v := range r.ScannedCves {
		ss, ok := byCVE[id]
		if !ok {
			continue
		}
		names := func(s datedStatement, pkg models.Package) bool {
			return slices.ContainsFunc(s.comps, func(c Component) bool { return namesPackage(c, r.Family, r.Release, pkg) })
		}
		if !slices.ContainsFunc(v.AffectedPackages, func(p models.PackageFixStatus) bool {
			pkg, ok := r.Packages[p.Name]
			return ok && slices.ContainsFunc(ss, func(s datedStatement) bool { return names(s, pkg) })
		}) {
			kept = append(kept, Kept{CveID: id, Reason: fmt.Sprintf("no statement names a package it was detected in (one names: %s)", ss[0].comps[0].ID)})
			continue
		}
		byPkg, reason := ruleOut(v, ss, names, r.Packages)
		if reason != "" {
			kept = append(kept, Kept{CveID: id, Reason: reason})
			continue
		}
		delete(r.ScannedCves, id)
		rm := Removed{CveID: id, Statements: make(map[string]Statement, len(byPkg))}
		for name, s := range byPkg {
			rm.Statements[name] = s.Statement
			removedBy[s.doc] = append(removedBy[s.doc], id)
		}
		removed = append(removed, rm)
	}
	slices.SortFunc(removed, func(a, b Removed) int { return strings.Compare(a.CveID, b.CveID) })
	slices.SortFunc(kept, func(a, b Kept) int { return strings.Compare(a.CveID, b.CveID) })

	for i, ids := range removedBy {
		if len(ids) == 0 {
			continue
		}
		// The document may have been applied before, beside others.
		j := slices.IndexFunc(r.AppliedVEX, func(a models.AppliedVEX) bool { return a.SHA256 == docs[i].SHA256 })
		if j < 0 {
			j = len(r.AppliedVEX)
			r.AppliedVEX = append(r.AppliedVEX, models.AppliedVEX{
				File:      docs[i].File,
				SHA256:    docs[i].SHA256,
				ID:        docs[i].ID,
				Timestamp: docs[i].Timestamp,
			})
		}
		ids = append(ids, r.AppliedVEX[j].RemovedCveIDs...)
		slices.Sort(ids)
		r.AppliedVEX[j].RemovedCveIDs = slices.Compact(ids)
	}
	return removed, kept
}

// ruleOut returns, for each package v was detected in, the statement that
// rules it out, or why v is not ruled out.
func ruleOut(v models.VulnInfo, ss []datedStatement, names func(datedStatement, models.Package) bool, pkgs models.Packages) (map[string]datedStatement, string) {
	switch {
	case len(v.LibraryFixedIns) > 0, len(v.CpeURIs) > 0, len(v.WpPackageFixStats) > 0, len(v.GitHubSecurityAlerts) > 0, len(v.WindowsKBFixedIns) > 0:
		return nil, "also detected outside OS packages"
	case len(v.AffectedPackages) == 0:
		return nil, "not detected in an OS package"
	}
	byPkg := make(map[string]datedStatement, len(v.AffectedPackages))
	for _, p := range v.AffectedPackages {
		pkg, ok := pkgs[p.Name]
		if !ok {
			return nil, fmt.Sprintf("%s is not in the packages of the result", p.Name)
		}
		matched := false
		s, ok := latest(ss, func(s datedStatement) bool {
			if names(s, pkg) {
				matched = true
				return true
			}
			return false
		})
		switch {
		case !matched:
			return nil, fmt.Sprintf("no statement names %s", p.Name)
		case !ok:
			return nil, fmt.Sprintf("the latest statements naming %s disagree", p.Name)
		case s.Status != StatusNotAffected:
			return nil, fmt.Sprintf("the latest statement naming %s is %s", p.Name, s.Status)
		}
		byPkg[p.Name] = s
	}
	return byPkg, ""
}

// datedStatement is a statement of docs[doc], with the components it is about
// on the server of the result.
type datedStatement struct {
	Statement
	ts    *time.Time
	doc   int
	comps []Component
}

// latest returns the latest of ss that match, and false when none matches or
// the latest ones disagree on the status. A statement without a timestamp is
// older than one with.
func latest(ss []datedStatement, match func(datedStatement) bool) (datedStatement, bool) {
	var best []datedStatement
	for _, s := range ss {
		if !match(s) {
			continue
		}
		c := +1
		if len(best) > 0 {
			c = compareTime(s.ts, best[0].ts)
		}
		switch {
		case c > 0:
			best = append(best[:0], s)
		case c == 0:
			best = append(best, s)
		}
	}
	if len(best) == 0 {
		return datedStatement{}, false
	}
	for _, s := range best[1:] {
		if s.Status != best[0].Status {
			return datedStatement{}, false
		}
	}
	return best[0], true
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

// namesPackage reports whether c, by its @id or its purl identifier, names pkg
// of a host of family/release. When both are purls, both have to name it.
func namesPackage(c Component, family, release string, pkg models.Package) bool {
	// The result has no hash of a package to confirm that it is that build.
	if len(c.Hashes) > 0 {
		return false
	}
	named := false
	for _, id := range []string{c.ID, c.Identifiers["purl"]} {
		purl, err := packageurl.FromString(id)
		if err != nil {
			continue
		}
		if purl.Type != purlType(family) || purl.Namespace != family {
			return false
		}
		// The purl spec has deb and apk names lowercased (packageurl-go
		// lowercases them when parsing), while kernel releases such as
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
		// A result may have no version for a package. A subpath names a part of
		// the package.
		if purl.Version == "" || purl.Subpath != "" {
			return false
		}
		version := pkg.Version
		if pkg.Release != "" {
			version = fmt.Sprintf("%s-%s", pkg.Version, pkg.Release)
		}
		q := purl.Qualifiers.Map()
		// vuls gives an epoch as part of the version (1:1.46.0-13.el9); the purl
		// spec gives it as a qualifier.
		purlVersion := purl.Version
		if e, ok := q["epoch"]; ok {
			if strings.Contains(purlVersion, ":") {
				return false
			}
			// vuls leaves out an epoch of 0, except where the package manager
			// gives it (0:1.2-3 on Debian).
			if e != "0" || strings.HasPrefix(version, "0:") {
				purlVersion = fmt.Sprintf("%s:%s", e, purlVersion)
			}
		}
		if purlVersion != version {
			return false
		}
		for k, v := range q {
			switch k {
			case "epoch":
			case "arch":
				// vuls's SBOM gives none for a package that has none in the result.
				if pkg.Arch != "" && v != pkg.Arch {
					return false
				}
			case "distro":
				if v != release {
					return false
				}
			case "repo":
				if v != pkg.Repository {
					return false
				}
			default:
				// The result does not tell whether the package has it.
				return false
			}
		}
		named = true
	}
	return named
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

//go:build !scanner

package subcmds

import (
	"context"
	"flag"
	"os"
	"path/filepath"
	"strings"

	"github.com/google/subcommands"

	"github.com/future-architect/vuls/config"
	"github.com/future-architect/vuls/logging"
	"github.com/future-architect/vuls/reporter"
	"github.com/future-architect/vuls/vex"
)

// VexApplyCmd is the subcommand that applies OpenVEX documents to scan results
type VexApplyCmd struct {
	vexPaths stringList
}

type stringList []string

func (l *stringList) String() string { return strings.Join(*l, ",") }

func (l *stringList) Set(v string) error {
	*l = append(*l, v)
	return nil
}

// Name return subcommand name
func (*VexApplyCmd) Name() string { return "vex-apply" }

// Synopsis return synopsis
func (*VexApplyCmd) Synopsis() string {
	return "Remove the CVEs OpenVEX documents mark not_affected from reported scan results"
}

// Usage return usage
func (*VexApplyCmd) Usage() string {
	return `vex-apply:
	vex-apply
		-vex=/path/to/openvex.json [-vex=...]
		[-results-dir=/path/to/results]
		[-log-to-file]
		[-log-dir=/path/to/log]
		[-debug]
		[-quiet]
		[RFC3339 datetime format under results dir]

	Run it after "vuls report", which writes the detected CVEs into the
	results. A CVE is removed when, for every package it was detected in,
	the latest statement naming the package by its purl
	(pkg:<deb|rpm|apk>/<family>/<name>@<version>, as vuls's SBOM gives it)
	is not_affected. A CVE also detected outside OS packages is kept.
	-debug shows why each CVE a statement is about was removed or kept.

	Only the results JSON is rewritten: run "vuls report" again for the
	reports and notifications. That run keeps the CVEs removed here, unless
	it is given -refresh-cve or none of the CVEs left in a result has CVE
	content (as when none is left), in which case it detects again.
`
}

// SetFlags set flag
func (p *VexApplyCmd) SetFlags(f *flag.FlagSet) {
	f.Var(&p.vexPaths, "vex", "/path/to/openvex.json (repeatable)")

	wd, _ := os.Getwd()
	f.StringVar(&config.Conf.ResultsDir, "results-dir", filepath.Join(wd, "results"), "/path/to/results")

	defaultLogDir := logging.GetDefaultLogDir()
	f.StringVar(&config.Conf.LogDir, "log-dir", defaultLogDir, "/path/to/log")
	f.BoolVar(&config.Conf.LogToFile, "log-to-file", false, "Output log to file")
	f.BoolVar(&config.Conf.Debug, "debug", false, "debug mode")
	f.BoolVar(&config.Conf.Quiet, "quiet", false, "Quiet mode. No output on stdout")
}

// Execute execute
func (p *VexApplyCmd) Execute(_ context.Context, f *flag.FlagSet, _ ...any) subcommands.ExitStatus {
	logging.Log = logging.NewCustomLogger(config.Conf.Debug, config.Conf.Quiet, config.Conf.LogToFile, config.Conf.LogDir, "", "")
	logging.Log.Infof("vuls-%s-%s", config.Version, config.Revision)

	if len(p.vexPaths) == 0 {
		logging.Log.Error("-vex is required")
		return subcommands.ExitUsageError
	}

	docs := make([]vex.Document, 0, len(p.vexPaths))
	for _, path := range p.vexPaths {
		d, err := vex.Load(path)
		if err != nil {
			logging.Log.Errorf("Failed to load OpenVEX: %+v", err)
			return subcommands.ExitFailure
		}
		docs = append(docs, d)
	}

	dir, err := reporter.JSONDir(config.Conf.ResultsDir, f.Args())
	if err != nil {
		logging.Log.Errorf("Failed to read from JSON: %+v", err)
		return subcommands.ExitFailure
	}
	results, err := reporter.LoadScanResults(dir)
	if err != nil {
		logging.Log.Errorf("Failed to read from JSON: %+v", err)
		return subcommands.ExitFailure
	}

	for _, r := range results {
		removed, kept := vex.Apply(&r, docs)
		for _, rm := range removed {
			for name, st := range rm.Statements {
				logging.Log.Debugf("%s: %s removed: %s is %s (%s): %s", r.FormatServerName(), rm.CveID, name, st.Status, st.Justification, st.ImpactStatement)
			}
		}
		for _, k := range kept {
			logging.Log.Debugf("%s: %s kept: %s", r.FormatServerName(), k.CveID, k.Reason)
		}
		logging.Log.Infof("%s: %d CVEs filtered by OpenVEX, %d CVEs kept that statements for this server are about", r.FormatServerName(), len(removed), len(kept))
		if len(removed) == 0 {
			continue
		}
		if err := reporter.OverwriteJSONFile(dir, r); err != nil {
			logging.Log.Errorf("Failed to write JSON: %+v", err)
			return subcommands.ExitFailure
		}
	}
	return subcommands.ExitSuccess
}

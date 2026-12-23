//go:build !scanner

package detector

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/future-architect/vuls/config"
	"github.com/future-architect/vuls/constant"
	"github.com/future-architect/vuls/models"
)

func TestListValidJSONDirs_SortedDescending(t *testing.T) {
	root := t.TempDir()

	names := []string{
		"2026-04-24T08-22-31+0000",
		"2026-04-25T08-27-25+0000",
		"2026-04-25T17-52-14+0000",
		"2026-04-25T18-20-55+0000",
		"2026-04-25T19-48-34+0000",
		"2026-04-27T13-02-05+0000",
		"2026-04-28T12-56-45+0000",
		"2026-04-29T12-57-26+0000",
		"2026-04-30T12-57-38+0000",
		"2026-05-01T12-57-29+0000",
		"2026-05-01T15-17-13+0000",
		"2026-05-01T15-33-21+0000",
		"not-a-timestamp",
	}
	for _, n := range names {
		if err := os.Mkdir(filepath.Join(root, n), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", n, err)
		}
	}

	got, err := ListValidJSONDirs(root)
	if err != nil {
		t.Fatalf("ListValidJSONDirs: %v", err)
	}

	want := []string{
		filepath.Join(root, "2026-05-01T15-33-21+0000"),
		filepath.Join(root, "2026-05-01T15-17-13+0000"),
		filepath.Join(root, "2026-05-01T12-57-29+0000"),
		filepath.Join(root, "2026-04-30T12-57-38+0000"),
		filepath.Join(root, "2026-04-29T12-57-26+0000"),
		filepath.Join(root, "2026-04-28T12-56-45+0000"),
		filepath.Join(root, "2026-04-27T13-02-05+0000"),
		filepath.Join(root, "2026-04-25T19-48-34+0000"),
		filepath.Join(root, "2026-04-25T18-20-55+0000"),
		filepath.Join(root, "2026-04-25T17-52-14+0000"),
		filepath.Join(root, "2026-04-25T08-27-25+0000"),
		filepath.Join(root, "2026-04-24T08-22-31+0000"),
	}

	if len(got) != len(want) {
		t.Fatalf("len(got)=%d want=%d\ngot=%v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("dirs[%d] = %s, want %s", i, got[i], want[i])
		}
	}
}

func TestNeedToRefreshCve(t *testing.T) {
	tests := []struct {
		name string
		in   models.ScanResult
		want bool
	}{
		{
			name: "only scanned",
			in:   models.ScanResult{ScannedCves: models.VulnInfos{}},
			want: true,
		},
		{
			name: "detected",
			in:   models.ScanResult{ScannedCves: models.VulnInfos{"CVE-2025-0001": {CveID: "CVE-2025-0001", CveContents: models.CveContents{models.Nvd: {{CveID: "CVE-2025-0001"}}}}}},
			want: false,
		},
		{
			name: "every detected CVE removed by vex-apply",
			in:   models.ScanResult{ReportedAt: time.Now(), ScannedCves: models.VulnInfos{}, AppliedVEX: []models.AppliedVEX{{File: "web.vex.json", RemovedCveIDs: []string{"CVE-2025-0001"}}}},
			want: false,
		},
		{
			name: "vex-apply before detection",
			in:   models.ScanResult{ScannedCves: models.VulnInfos{"CVE-2025-0002": {CveID: "CVE-2025-0002"}}, AppliedVEX: []models.AppliedVEX{{File: "web.vex.json", RemovedCveIDs: []string{"CVE-2025-0001"}}}},
			want: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := needToRefreshCve(tt.in); got != tt.want {
				t.Errorf("needToRefreshCve() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestDetectAppliedVEX(t *testing.T) {
	record := func() []models.AppliedVEX {
		return []models.AppliedVEX{{File: "web.vex.json", RemovedCveIDs: []string{"CVE-2025-0001"}}}
	}
	// ScannedVia trivy skips the detection that needs the vuls2 db.
	result := models.ScanResult{ServerName: "web", Family: constant.Ubuntu, Release: "24.04", ScannedVia: "trivy"}
	tests := []struct {
		name       string
		scannedBy  string
		reportedAt time.Time
		refresh    bool
		want       []models.AppliedVEX
	}{
		{name: "detected already", reportedAt: time.Now(), want: record()},
		{name: "refresh", reportedAt: time.Now(), refresh: true},
		{name: "vex-apply before detection"},
		{name: "refresh of what is not detected again", scannedBy: "trivy", reportedAt: time.Now(), refresh: true, want: record()},
	}
	defer func(b bool) { config.Conf.RefreshCve = b }(config.Conf.RefreshCve)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config.Conf.RefreshCve = tt.refresh
			r := result
			r.ScannedBy, r.ReportedAt, r.AppliedVEX = tt.scannedBy, tt.reportedAt, record()
			got, err := Detect([]models.ScanResult{r}, t.TempDir())
			if err != nil {
				t.Fatalf("Detect() error = %v", err)
			}
			if !reflect.DeepEqual(got[0].AppliedVEX, tt.want) {
				t.Errorf("AppliedVEX = %+v, want %+v", got[0].AppliedVEX, tt.want)
			}
		})
	}
}

package scanner

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	gocmp "github.com/google/go-cmp/cmp"
	gocmpopts "github.com/google/go-cmp/cmp/cmpopts"
	"github.com/k0kubun/pp"

	"github.com/future-architect/vuls/cache"
	"github.com/future-architect/vuls/config"
	"github.com/future-architect/vuls/constant"
	"github.com/future-architect/vuls/logging"
	"github.com/future-architect/vuls/models"
)

func TestGetCveIDsFromChangelog(t *testing.T) {

	var tests = []struct {
		in        []string
		cveIDs    []DetectedCveID
		changelog models.Changelog
	}{
		{
			//0 verubuntu1
			[]string{
				"systemd",
				"228-4ubuntu1",
				`systemd (229-2) unstable; urgency=medium
systemd (229-1) unstable; urgency=medium
systemd (228-6) unstable; urgency=medium
CVE-2015-2325: heap buffer overflow in compile_branch(). (Closes: #781795)
CVE-2015-2326: heap buffer overflow in pcre_compile2(). (Closes: #783285)
CVE-2015-3210: heap buffer overflow in pcre_compile2() /
systemd (228-5) unstable; urgency=medium
systemd (228-4) unstable; urgency=medium
systemd (228-3) unstable; urgency=medium`,
			},
			[]DetectedCveID{
				{"CVE-2015-2325", models.ChangelogExactMatch},
				{"CVE-2015-2326", models.ChangelogExactMatch},
				{"CVE-2015-3210", models.ChangelogExactMatch},
			},
			models.Changelog{
				Contents: `systemd (229-2) unstable; urgency=medium
systemd (229-1) unstable; urgency=medium
systemd (228-6) unstable; urgency=medium
CVE-2015-2325: heap buffer overflow in compile_branch(). (Closes: #781795)
CVE-2015-2326: heap buffer overflow in pcre_compile2(). (Closes: #783285)
CVE-2015-3210: heap buffer overflow in pcre_compile2() /
systemd (228-5) unstable; urgency=medium`,
				Method: models.ChangelogExactMatchStr,
			},
		},
		{
			//1 ver
			[]string{
				"libpcre3",
				"2:8.35-7.1ubuntu1",
				`pcre3 (2:8.38-2) unstable; urgency=low
		 pcre3 (2:8.38-1) unstable; urgency=low
		 pcre3 (2:8.35-8) unstable; urgency=low
		 pcre3 (2:8.35-7.4) unstable; urgency=medium
		 pcre3 (2:8.35-7.3) unstable; urgency=medium
		 pcre3 (2:8.35-7.2) unstable; urgency=low
		 CVE-2015-2325: heap buffer overflow in compile_branch(). (Closes: #781795)
		 CVE-2015-2326: heap buffer overflow in pcre_compile2(). (Closes: #783285)
		 CVE-2015-3210: heap buffer overflow in pcre_compile2() /
		 pcre3 (2:8.35-7.1) unstable; urgency=medium
		 pcre3 (2:8.35-7) unstable; urgency=medium`,
			},
			[]DetectedCveID{
				{"CVE-2015-2325", models.ChangelogExactMatch},
				{"CVE-2015-2326", models.ChangelogExactMatch},
				{"CVE-2015-3210", models.ChangelogExactMatch},
			},
			models.Changelog{
				Contents: `pcre3 (2:8.38-2) unstable; urgency=low
		 pcre3 (2:8.38-1) unstable; urgency=low
		 pcre3 (2:8.35-8) unstable; urgency=low
		 pcre3 (2:8.35-7.4) unstable; urgency=medium
		 pcre3 (2:8.35-7.3) unstable; urgency=medium
		 pcre3 (2:8.35-7.2) unstable; urgency=low
		 CVE-2015-2325: heap buffer overflow in compile_branch(). (Closes: #781795)
		 CVE-2015-2326: heap buffer overflow in pcre_compile2(). (Closes: #783285)
		 CVE-2015-3210: heap buffer overflow in pcre_compile2() /`,
				Method: models.ChangelogExactMatchStr,
			},
		},
		{
			//2 ver-ubuntu3
			[]string{
				"sysvinit",
				"2.88dsf-59.2ubuntu3",
				`sysvinit (2.88dsf-59.3ubuntu1) xenial; urgency=low
		 sysvinit (2.88dsf-59.3) unstable; urgency=medium
		 CVE-2015-2325: heap buffer overflow in compile_branch(). (Closes: #781795)
		 CVE-2015-2326: heap buffer overflow in pcre_compile2(). (Closes: #783285)
		 CVE-2015-3210: heap buffer overflow in pcre_compile2() /
		 sysvinit (2.88dsf-59.2ubuntu3) xenial; urgency=medium
		 sysvinit (2.88dsf-59.2ubuntu2) wily; urgency=medium
		 sysvinit (2.88dsf-59.2ubuntu1) wily; urgency=medium
		 CVE-2015-2321: heap buffer overflow in pcre_compile2(). (Closes: #783285)
		 sysvinit (2.88dsf-59.2) unstable; urgency=medium
		 sysvinit (2.88dsf-59.1ubuntu3) wily; urgency=medium
		 CVE-2015-2322: heap buffer overflow in pcre_compile2(). (Closes: #783285)
		 sysvinit (2.88dsf-59.1ubuntu2) wily; urgency=medium
		 sysvinit (2.88dsf-59.1ubuntu1) wily; urgency=medium
		 sysvinit (2.88dsf-59.1) unstable; urgency=medium
		 CVE-2015-2326: heap buffer overflow in pcre_compile2(). (Closes: #783285)
		 sysvinit (2.88dsf-59) unstable; urgency=medium
		 sysvinit (2.88dsf-58) unstable; urgency=low
		 sysvinit (2.88dsf-57) unstable; urgency=low`,
			},
			[]DetectedCveID{
				{"CVE-2015-2325", models.ChangelogExactMatch},
				{"CVE-2015-2326", models.ChangelogExactMatch},
				{"CVE-2015-3210", models.ChangelogExactMatch},
			},
			models.Changelog{
				Contents: `sysvinit (2.88dsf-59.3ubuntu1) xenial; urgency=low
		 sysvinit (2.88dsf-59.3) unstable; urgency=medium
		 CVE-2015-2325: heap buffer overflow in compile_branch(). (Closes: #781795)
		 CVE-2015-2326: heap buffer overflow in pcre_compile2(). (Closes: #783285)
		 CVE-2015-3210: heap buffer overflow in pcre_compile2() /`,
				Method: models.ChangelogExactMatchStr,
			},
		},
		{
			//3  1:ver-ubuntu3
			[]string{
				"bsdutils",
				"1:2.27.1-1ubuntu3",
				`util-linux (2.27.1-3ubuntu1) xenial; urgency=medium
		 util-linux (2.27.1-3) unstable; urgency=medium
		 CVE-2015-2325: heap buffer overflow in compile_branch(). (Closes: #781795)
		 CVE-2015-2326: heap buffer overflow in pcre_compile2(). (Closes: #783285)
		 CVE-2015-3210: CVE-2016-1000000heap buffer overflow in pcre_compile2() /
		 util-linux (2.27.1-2) unstable; urgency=medium
		 util-linux (2.27.1-1ubuntu4) xenial; urgency=medium
		 util-linux (2.27.1-1ubuntu3) xenial; urgency=medium
		 util-linux (2.27.1-1ubuntu2) xenial; urgency=medium
		 util-linux (2.27.1-1ubuntu1) xenial; urgency=medium
		 util-linux (2.27.1-1) unstable; urgency=medium
		 util-linux (2.27-3ubuntu1) xenial; urgency=medium`,
			},
			[]DetectedCveID{},
			models.Changelog{
				// Contents: `util-linux (2.27.1-3ubuntu1) xenial; urgency=medium
				// util-linux (2.27.1-3) unstable; urgency=medium
				// CVE-2015-2325: heap buffer overflow in compile_branch(). (Closes: #781795)
				// CVE-2015-2326: heap buffer overflow in pcre_compile2(). (Closes: #783285)
				// CVE-2015-3210: CVE-2016-1000000heap buffer overflow in pcre_compile2() /
				// util-linux (2.27.1-2) unstable; urgency=medium
				// util-linux (2.27.1-1ubuntu4) xenial; urgency=medium
				// util-linux (2.27.1-1ubuntu3) xenial; urgency=medium`,
				Method: models.ChangelogExactMatchStr,
			},
		},
		{
			//4 1:ver-ubuntu3
			[]string{
				"bsdutils",
				"1:2.27-3ubuntu3",
				`util-linux (2.27.1-3ubuntu1) xenial; urgency=medium
		 util-linux (2.27.1-3) unstable; urgency=medium
		 CVE-2015-2325: heap buffer overflow in compile_branch(). (Closes: #781795)
		 CVE-2015-2326: heap buffer overflow in pcre_compile2(). (Closes: #783285)
		 CVE-2015-3210: CVE-2016-1000000heap buffer overflow in pcre_compile2() /
		 util-linux (2.27.1-2) unstable; urgency=medium
		 util-linux (2.27.1-1ubuntu4) xenial; urgency=medium
		 util-linux (2.27.1-1ubuntu3) xenial; urgency=medium
		 util-linux (2.27.1-1ubuntu2) xenial; urgency=medium
		 util-linux (2.27.1-1ubuntu1) xenial; urgency=medium
		 util-linux (2.27.1-1) unstable; urgency=medium
		 util-linux (2.27-3) xenial; urgency=medium`,
			},
			[]DetectedCveID{},
			models.Changelog{
				// Contents: `util-linux (2.27.1-3ubuntu1) xenial; urgency=medium
				// util-linux (2.27.1-3) unstable; urgency=medium
				// CVE-2015-2325: heap buffer overflow in compile_branch(). (Closes: #781795)
				// CVE-2015-2326: heap buffer overflow in pcre_compile2(). (Closes: #783285)
				// CVE-2015-3210: CVE-2016-1000000heap buffer overflow in pcre_compile2() /
				// util-linux (2.27.1-2) unstable; urgency=medium
				// util-linux (2.27.1-1ubuntu4) xenial; urgency=medium
				// util-linux (2.27.1-1ubuntu3) xenial; urgency=medium
				// util-linux (2.27.1-1ubuntu2) xenial; urgency=medium
				// util-linux (2.27.1-1ubuntu1) xenial; urgency=medium
				// util-linux (2.27.1-1) unstable; urgency=medium`,
				Method: models.ChangelogExactMatchStr,
			},
		},
		{
			//5 https://github.com/future-architect/vuls/pull/350
			[]string{
				"tar",
				"1.27.1-2+b1",
				`tar (1.27.1-2+deb8u1) jessie-security; urgency=high
		   * CVE-2016-6321: Bypassing the extract path name.
		 tar (1.27.1-2) unstable; urgency=low`,
			},
			[]DetectedCveID{
				{"CVE-2016-6321", models.ChangelogExactMatch},
			},
			models.Changelog{
				Contents: `tar (1.27.1-2+deb8u1) jessie-security; urgency=high
		   * CVE-2016-6321: Bypassing the extract path name.`,
				Method: models.ChangelogExactMatchStr,
			},
		},
	}

	d := newDebian(config.ServerInfo{})
	d.Distro.Family = "ubuntu"
	for i, tt := range tests {
		aCveIDs, aPack := d.getCveIDsFromChangelog(tt.in[2], tt.in[0], tt.in[1])
		if len(aCveIDs) != len(tt.cveIDs) {
			t.Errorf("[%d] Len of return array aren't same. expected %#v, actual %#v", i, tt.cveIDs, aCveIDs)
			t.Error(pp.Sprintf("%s", tt.in))
			continue
		}
		for j := range tt.cveIDs {
			if !reflect.DeepEqual(tt.cveIDs[j], aCveIDs[j]) {
				t.Errorf("[%d] expected %v, actual %v", i, tt.cveIDs[j], aCveIDs[j])
			}
		}

		if aPack.Changelog.Contents != tt.changelog.Contents {
			t.Error(pp.Sprintf("[%d] expected: %s, actual: %s", i, tt.changelog.Contents, aPack.Changelog.Contents))
		}

		if aPack.Changelog.Method != tt.changelog.Method {
			t.Error(pp.Sprintf("[%d] expected: %s, actual: %s", i, tt.changelog.Method, aPack.Changelog.Method))
		}
	}
}

func TestGetUpdatablePackNames(t *testing.T) {

	var tests = []struct {
		in       string
		expected []string
	}{
		{ // Ubuntu 12.04
			`Reading package lists... Done
Building dependency tree
Reading state information... Done
The following packages will be upgraded:
  apt ca-certificates cpio dpkg e2fslibs e2fsprogs gnupg gpgv libc-bin libc6 libcomerr2 libpcre3
  libpng12-0 libss2 libssl1.0.0 libudev0 multiarch-support openssl tzdata udev upstart
21 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.`,
			[]string{
				"apt",
				"ca-certificates",
				"cpio",
				"dpkg",
				"e2fslibs",
				"e2fsprogs",
				"gnupg",
				"gpgv",
				"libc-bin",
				"libc6",
				"libcomerr2",
				"libpcre3",
				"libpng12-0",
				"libss2",
				"libssl1.0.0",
				"libudev0",
				"multiarch-support",
				"openssl",
				"tzdata",
				"udev",
				"upstart",
			},
		},
		{ // Ubuntu 14.04
			`Reading package lists... Done
Building dependency tree
Reading state information... Done
Calculating upgrade... Done
The following packages will be upgraded:
  apt apt-utils base-files bsdutils coreutils cpio dh-python dpkg e2fslibs
  e2fsprogs gcc-4.8-base gcc-4.9-base gnupg gpgv ifupdown initscripts iproute2
  isc-dhcp-client isc-dhcp-common libapt-inst1.5 libapt-pkg4.12 libblkid1
  libc-bin libc6 libcgmanager0 libcomerr2 libdrm2 libexpat1 libffi6 libgcc1
  libgcrypt11 libgnutls-openssl27 libgnutls26 libmount1 libpcre3 libpng12-0
  libpython3.4-minimal libpython3.4-stdlib libsqlite3-0 libss2 libssl1.0.0
  libstdc++6 libtasn1-6 libudev1 libuuid1 login mount multiarch-support
  ntpdate passwd python3.4 python3.4-minimal rsyslog sudo sysv-rc
  sysvinit-utils tzdata udev util-linux
59 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.
`,
			[]string{
				"apt",
				"apt-utils",
				"base-files",
				"bsdutils",
				"coreutils",
				"cpio",
				"dh-python",
				"dpkg",
				"e2fslibs",
				"e2fsprogs",
				"gcc-4.8-base",
				"gcc-4.9-base",
				"gnupg",
				"gpgv",
				"ifupdown",
				"initscripts",
				"iproute2",
				"isc-dhcp-client",
				"isc-dhcp-common",
				"libapt-inst1.5",
				"libapt-pkg4.12",
				"libblkid1",
				"libc-bin",
				"libc6",
				"libcgmanager0",
				"libcomerr2",
				"libdrm2",
				"libexpat1",
				"libffi6",
				"libgcc1",
				"libgcrypt11",
				"libgnutls-openssl27",
				"libgnutls26",
				"libmount1",
				"libpcre3",
				"libpng12-0",
				"libpython3.4-minimal",
				"libpython3.4-stdlib",
				"libsqlite3-0",
				"libss2",
				"libssl1.0.0",
				"libstdc++6",
				"libtasn1-6",
				"libudev1",
				"libuuid1",
				"login",
				"mount",
				"multiarch-support",
				"ntpdate",
				"passwd",
				"python3.4",
				"python3.4-minimal",
				"rsyslog",
				"sudo",
				"sysv-rc",
				"sysvinit-utils",
				"tzdata",
				"udev",
				"util-linux",
			},
		},
		{
			//Ubuntu12.04
			`Reading package lists... Done
Building dependency tree
Reading state information... Done
0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.`,
			[]string{},
		},
		{
			//Ubuntu14.04
			`Reading package lists... Done
Building dependency tree
Reading state information... Done
Calculating upgrade... Done
0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.`,
			[]string{},
		},
	}

	d := newDebian(config.ServerInfo{})
	for _, tt := range tests {
		actual, err := d.parseAptGetUpgrade(tt.in)
		if err != nil {
			t.Errorf("Returning error is unexpected")
		}
		if len(tt.expected) != len(actual) {
			t.Errorf("Result length is not as same as expected. expected: %d, actual: %d", len(tt.expected), len(actual))
			_, _ = pp.Println(tt.expected)
			_, _ = pp.Println(actual)
			return
		}
		for i := range tt.expected {
			if tt.expected[i] != actual[i] {
				t.Errorf("[%d] expected %s, actual %s", i, tt.expected[i], actual[i])
			}
		}
	}
}

func TestGetChangelogCache(t *testing.T) {
	const servername = "server1"
	pack := models.Package{
		Name:       "apt",
		Version:    "1.0.0",
		NewVersion: "1.0.1",
	}
	var meta = cache.Meta{
		Name: servername,
		Distro: config.Distro{
			Family:  "ubuntu",
			Release: "16.04",
		},
		Packs: models.Packages{
			"apt": pack,
		},
	}

	const path = "/tmp/vuls-test-cache-11111111.db"
	log := logging.NewNormalLogger()
	if err := cache.SetupBolt(path, log); err != nil {
		t.Errorf("Failed to setup bolt: %s", err)
	}
	defer os.Remove(path)

	if err := cache.DB.EnsureBuckets(meta); err != nil {
		t.Errorf("Failed to ensure buckets: %s", err)
	}

	d := newDebian(config.ServerInfo{})
	actual := d.getChangelogCache(&meta, pack)
	if actual != "" {
		t.Errorf("Failed to get empty string from cache:")
	}

	clog := "changelog-text"
	if err := cache.DB.PutChangelog(servername, "apt", clog); err != nil {
		t.Errorf("Failed to put changelog: %s", err)
	}

	actual = d.getChangelogCache(&meta, pack)
	if actual != clog {
		t.Errorf("Failed to get changelog from cache: %s", actual)
	}

	// increment a version of the pack
	pack.NewVersion = "1.0.2"
	actual = d.getChangelogCache(&meta, pack)
	if actual != "" {
		t.Errorf("The changelog is not invalidated: %s", actual)
	}

	// change a name of the pack
	pack.Name = "bash"
	actual = d.getChangelogCache(&meta, pack)
	if actual != "" {
		t.Errorf("The changelog is not invalidated: %s", actual)
	}
}

func TestSplitAptCachePolicy(t *testing.T) {
	var tests = []struct {
		stdout   string
		expected map[string]string
	}{
		// This function parse apt-cache policy by using Regexp multi-line mode.
		// So, test data includes "\r\n"
		{
			"apt:\r\n  Installed: 1.2.6\r\n  Candidate: 1.2.12~ubuntu16.04.1\r\n  Version table:\r\n     1.2.12~ubuntu16.04.1 500\r\n        500 http://archive.ubuntu.com/ubuntu xenial-updates/main amd64 Packages\r\n     1.2.10ubuntu1 500\r\n        500 http://archive.ubuntu.com/ubuntu xenial/main amd64 Packages\r\n *** 1.2.6 100\r\n        100 /var/lib/dpkg/status\r\napt-utils:\r\n  Installed: 1.2.6\r\n  Candidate: 1.2.12~ubuntu16.04.1\r\n  Version table:\r\n     1.2.12~ubuntu16.04.1 500\r\n        500 http://archive.ubuntu.com/ubuntu xenial-updates/main amd64 Packages\r\n     1.2.10ubuntu1 500\r\n        500 http://archive.ubuntu.com/ubuntu xenial/main amd64 Packages\r\n *** 1.2.6 100\r\n        100 /var/lib/dpkg/status\r\nbase-files:\r\n  Installed: 9.4ubuntu3\r\n  Candidate: 9.4ubuntu4.2\r\n  Version table:\r\n     9.4ubuntu4.2 500\r\n        500 http://archive.ubuntu.com/ubuntu xenial-updates/main amd64 Packages\r\n     9.4ubuntu4 500\r\n        500 http://archive.ubuntu.com/ubuntu xenial/main amd64 Packages\r\n *** 9.4ubuntu3 100\r\n        100 /var/lib/dpkg/status\r\n",

			map[string]string{
				"apt": "apt:\r\n  Installed: 1.2.6\r\n  Candidate: 1.2.12~ubuntu16.04.1\r\n  Version table:\r\n     1.2.12~ubuntu16.04.1 500\r\n        500 http://archive.ubuntu.com/ubuntu xenial-updates/main amd64 Packages\r\n     1.2.10ubuntu1 500\r\n        500 http://archive.ubuntu.com/ubuntu xenial/main amd64 Packages\r\n *** 1.2.6 100\r\n        100 /var/lib/dpkg/status\r\n",

				"apt-utils": "apt-utils:\r\n  Installed: 1.2.6\r\n  Candidate: 1.2.12~ubuntu16.04.1\r\n  Version table:\r\n     1.2.12~ubuntu16.04.1 500\r\n        500 http://archive.ubuntu.com/ubuntu xenial-updates/main amd64 Packages\r\n     1.2.10ubuntu1 500\r\n        500 http://archive.ubuntu.com/ubuntu xenial/main amd64 Packages\r\n *** 1.2.6 100\r\n        100 /var/lib/dpkg/status\r\n",

				"base-files": "base-files:\r\n  Installed: 9.4ubuntu3\r\n  Candidate: 9.4ubuntu4.2\r\n  Version table:\r\n     9.4ubuntu4.2 500\r\n        500 http://archive.ubuntu.com/ubuntu xenial-updates/main amd64 Packages\r\n     9.4ubuntu4 500\r\n        500 http://archive.ubuntu.com/ubuntu xenial/main amd64 Packages\r\n *** 9.4ubuntu3 100\r\n        100 /var/lib/dpkg/status\r\n",
			},
		},
	}

	d := newDebian(config.ServerInfo{})
	for _, tt := range tests {
		actual := d.splitAptCachePolicy(tt.stdout)
		if !reflect.DeepEqual(tt.expected, actual) {
			e := pp.Sprintf("%v", tt.expected)
			a := pp.Sprintf("%v", actual)
			t.Errorf("expected %s, actual %s", e, a)
		}
	}
}

func TestParseAptCachePolicy(t *testing.T) {

	var tests = []struct {
		stdout   string
		name     string
		expected packCandidateVer
	}{
		{
			// Ubuntu 16.04
			`openssl:
  Installed: 1.0.2f-2ubuntu1
  Candidate: 1.0.2g-1ubuntu2
  Version table:
     1.0.2g-1ubuntu2 500
        500 http://archive.ubuntu.com/ubuntu xenial/main amd64 Packages
 *** 1.0.2f-2ubuntu1 100
        100 /var/lib/dpkg/status`,
			"openssl",
			packCandidateVer{
				Name:      "openssl",
				Installed: "1.0.2f-2ubuntu1",
				Candidate: "1.0.2g-1ubuntu2",
				Repo:      "xenial/main",
			},
		},
		{
			// Ubuntu 14.04
			`openssl:
  Installed: 1.0.1f-1ubuntu2.16
  Candidate: 1.0.1f-1ubuntu2.17
  Version table:
     1.0.1f-1ubuntu2.17 0
        500 http://archive.ubuntu.com/ubuntu/ trusty-updates/main amd64 Packages
        500 http://archive.ubuntu.com/ubuntu/ trusty-security/main amd64 Packages
 *** 1.0.1f-1ubuntu2.16 0
        100 /var/lib/dpkg/status
     1.0.1f-1ubuntu2 0
        500 http://archive.ubuntu.com/ubuntu/ trusty/main amd64 Packages`,
			"openssl",
			packCandidateVer{
				Name:      "openssl",
				Installed: "1.0.1f-1ubuntu2.16",
				Candidate: "1.0.1f-1ubuntu2.17",
				Repo:      "trusty-updates/main",
			},
		},
		{
			// Ubuntu 12.04
			`openssl:
  Installed: 1.0.1-4ubuntu5.33
  Candidate: 1.0.1-4ubuntu5.34
  Version table:
     1.0.1-4ubuntu5.34 0
        500 http://archive.ubuntu.com/ubuntu/ precise-updates/main amd64 Packages
        500 http://archive.ubuntu.com/ubuntu/ precise-security/main amd64 Packages
 *** 1.0.1-4ubuntu5.33 0
        100 /var/lib/dpkg/status
     1.0.1-4ubuntu3 0
        500 http://archive.ubuntu.com/ubuntu/ precise/main amd64 Packages`,
			"openssl",
			packCandidateVer{
				Name:      "openssl",
				Installed: "1.0.1-4ubuntu5.33",
				Candidate: "1.0.1-4ubuntu5.34",
				Repo:      "precise-updates/main",
			},
		},
		{
			// nvidia-container-toolkit
			`nvidia-container-toolkit:
  Installed: 1.14.2-1
  Candidate: 1.14.3-1
  Version table:
     1.14.3-1 500
        500 https://nvidia.github.io/libnvidia-container/stable/deb/amd64  Packages
 *** 1.14.2-1 500
        500 https://nvidia.github.io/libnvidia-container/stable/deb/amd64  Packages
        100 /var/lib/dpkg/status
     1.14.1-1 500
        500 https://nvidia.github.io/libnvidia-container/stable/deb/amd64  Packages
     1.14.0-1 500
        500 https://nvidia.github.io/libnvidia-container/stable/deb/amd64  Packages`,
			"nvidia-container-toolkit",
			packCandidateVer{
				Name:      "nvidia-container-toolkit",
				Installed: "1.14.2-1",
				Candidate: "1.14.3-1",
				Repo:      "",
			},
		},
	}

	d := newDebian(config.ServerInfo{})
	for _, tt := range tests {
		actual, err := d.parseAptCachePolicy(tt.stdout, tt.name)
		if err != nil {
			t.Errorf("Error has occurred: %s, actual: %#v", err, actual)
		}
		if !reflect.DeepEqual(tt.expected, actual) {
			e := pp.Sprintf("%v", tt.expected)
			a := pp.Sprintf("%v", actual)
			t.Errorf("expected %s, actual %s", e, a)
		}
	}
}

func TestParseCheckRestart(t *testing.T) {
	r := newDebian(config.ServerInfo{})
	r.Distro = config.Distro{Family: "debian"}
	var tests = []struct {
		in              string
		out             models.Packages
		unknownServices []string
	}{
		{
			in: `Found 27 processes using old versions of upgraded files
(19 distinct programs)
(15 distinct packages)

Of these, 14 seem to contain systemd service definitions or init scripts which can be used to restart them.
The following packages seem to have definitions that could be used
to restart their services:
varnish:
	3490	/usr/sbin/varnishd
	3704	/usr/sbin/varnishd
memcached:
	3636	/usr/bin/memcached
openssh-server:
	1252	/usr/sbin/sshd
	1184	/usr/sbin/sshd
accountsservice:
	462     /usr/lib/accountsservice/accounts-daemon

These are the systemd services:
systemctl restart accounts-daemon.service

These are the initd scripts:
service varnish restart
service memcached restart
service ssh restart

These processes (1) do not seem to have an associated init script to restart them:
util-linux:
	3650	/sbin/agetty
	3648	/sbin/agetty`,
			out: models.NewPackages(
				models.Package{
					Name: "varnish",
					NeedRestartProcs: []models.NeedRestartProcess{
						{
							PID:         "3490",
							Path:        "/usr/sbin/varnishd",
							ServiceName: "varnish",
							HasInit:     true,
						},
						{
							PID:         "3704",
							Path:        "/usr/sbin/varnishd",
							ServiceName: "varnish",
							HasInit:     true,
						},
					},
				},
				models.Package{
					Name: "memcached",
					NeedRestartProcs: []models.NeedRestartProcess{
						{
							PID:         "3636",
							Path:        "/usr/bin/memcached",
							ServiceName: "memcached",
							HasInit:     true,
						},
					},
				},
				models.Package{
					Name: "openssh-server",
					NeedRestartProcs: []models.NeedRestartProcess{
						{
							PID:         "1252",
							Path:        "/usr/sbin/sshd",
							ServiceName: "",
							HasInit:     true,
						},
						{
							PID:         "1184",
							Path:        "/usr/sbin/sshd",
							ServiceName: "",
							HasInit:     true,
						},
					},
				},
				models.Package{
					Name: "accountsservice",
					NeedRestartProcs: []models.NeedRestartProcess{
						{
							PID:         "462",
							Path:        "/usr/lib/accountsservice/accounts-daemon",
							ServiceName: "",
							HasInit:     true,
						},
					},
				},
				models.Package{
					Name: "util-linux",
					NeedRestartProcs: []models.NeedRestartProcess{
						{
							PID:     "3650",
							Path:    "/sbin/agetty",
							HasInit: false,
						},
						{
							PID:     "3648",
							Path:    "/sbin/agetty",
							HasInit: false,
						},
					},
				},
			),
			unknownServices: []string{"ssh"},
		},
		{
			in: `Found 9 processes using old versions of upgraded files
(8 distinct programs)
(4 distinct packages)

Of these, 2 seem to contain systemd service definitions or init scripts which can be used to restart them.
The following packages seem to have definitions that could be used
to restart their services:
util-linux:
	949	/usr/sbin/agetty
openssh-server:i386:
	1327	/usr/sbin/sshd
	1372	/usr/sbin/sshd

These are the systemd services:
systemctl restart fstrim.service

These are the initd scripts:
service ssh restart

These processes (2) do not seem to have an associated init script to restart them:
dbus-daemon:
	718	/usr/bin/dbus-daemon
bash:
	1373	/usr/bin/bash`,
			out: models.NewPackages(
				models.Package{
					Name: "util-linux",
					NeedRestartProcs: []models.NeedRestartProcess{
						{
							PID:     "949",
							Path:    "/usr/sbin/agetty",
							HasInit: true,
						},
					},
				},
				models.Package{
					Name: "openssh-server",
					NeedRestartProcs: []models.NeedRestartProcess{
						{
							PID:     "1327",
							Path:    "/usr/sbin/sshd",
							HasInit: true,
						},
						{
							PID:     "1372",
							Path:    "/usr/sbin/sshd",
							HasInit: true,
						},
					},
				},
				models.Package{
					Name: "dbus-daemon",
					NeedRestartProcs: []models.NeedRestartProcess{
						{
							PID:     "718",
							Path:    "/usr/bin/dbus-daemon",
							HasInit: false,
						},
					},
				},
				models.Package{
					Name: "bash",
					NeedRestartProcs: []models.NeedRestartProcess{
						{
							PID:     "1373",
							Path:    "/usr/bin/bash",
							HasInit: false,
						},
					},
				},
			),
			unknownServices: []string{"ssh"},
		},
		{
			in:              `Found 0 processes using old versions of upgraded files`,
			out:             models.Packages{},
			unknownServices: []string{},
		},
	}

	for _, tt := range tests {
		packages, services, err := r.parseCheckRestart(tt.in, nil)
		if err != nil {
			t.Fatal(err)
		}
		if diff := gocmp.Diff(tt.out, packages); diff != "" {
			t.Errorf("packages mismatch (-want +got):\n%s", diff)
		}
		if !reflect.DeepEqual(tt.unknownServices, services) {
			t.Errorf("expected %s, actual %s", tt.unknownServices, services)
		}
	}
}

func Test_debian_parseGetPkgName(t *testing.T) {
	type args struct {
		stdout string
	}
	tests := []struct {
		name         string
		args         args
		wantPkgNames []string
	}{
		{
			name: "success",
			args: args{
				stdout: `udev: /lib/systemd/systemd-udevd
dpkg-query: no path found matching pattern /lib/modules/3.16.0-6-amd64/modules.alias.bin
udev: /lib/systemd/systemd-udevd
dpkg-query: no path found matching pattern /lib/udev/hwdb.bin
libuuid1:amd64: /lib/x86_64-linux-gnu/libuuid.so.1.3.0`,
			},
			wantPkgNames: []string{
				"libuuid1",
				"udev",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotPkgNames := (&debian{}).parseGetPkgName(tt.args.stdout)
			slices.Sort(gotPkgNames)
			if !reflect.DeepEqual(gotPkgNames, tt.wantPkgNames) {
				t.Errorf("debian.parseGetPkgName() = %v, want %v", gotPkgNames, tt.wantPkgNames)
			}
		})
	}
}

func TestParseChangelog(t *testing.T) {
	type args struct {
		changelog string
		name      string
		ver       string
	}
	type expect struct {
		cveIDs []DetectedCveID
		pack   models.Package
	}
	tests := []struct {
		packName string
		args     args
		expect   expect
	}{
		{
			packName: "vlc",
			args: args{
				changelog: `vlc (3.0.11-0+deb10u1+rpt2) buster; urgency=medium

  * Add MMAL patch 19

 -- Serge Schneider <serge@raspberrypi.com>  Wed, 29 Jul 2020 14:28:28 +0100

vlc (3.0.11-0+deb10u1+rpt1) buster; urgency=high

  * Add MMAL patch 18
  * Add libxrandr-dev dependency
  * Add libdrm-dev dependency
  * Disable vdpau, libva, aom
  * Enable dav1d

 -- Serge Schneider <serge@raspberrypi.com>  Wed, 17 Jun 2020 10:30:58 +0100

vlc (3.0.11-0+deb10u1) buster-security; urgency=high

  * New upstream release
    - Fix heap-based buffer overflow in hxxx_nall (CVE-2020-13428)

 -- Sebastian Ramacher <sramacher@debian.org>  Mon, 15 Jun 2020 23:08:37 +0200

vlc (3.0.10-0+deb10u1) buster-security; urgency=medium`,
				name: "vlc",
				ver:  "3.0.10-0+deb10u1+rpt2",
			},
			expect: expect{
				cveIDs: []DetectedCveID{{"CVE-2020-13428", models.ChangelogExactMatch}},
				pack: models.Package{Changelog: &models.Changelog{
					Contents: `vlc (3.0.11-0+deb10u1+rpt2) buster; urgency=medium

  * Add MMAL patch 19

 -- Serge Schneider <serge@raspberrypi.com>  Wed, 29 Jul 2020 14:28:28 +0100

vlc (3.0.11-0+deb10u1+rpt1) buster; urgency=high

  * Add MMAL patch 18
  * Add libxrandr-dev dependency
  * Add libdrm-dev dependency
  * Disable vdpau, libva, aom
  * Enable dav1d

 -- Serge Schneider <serge@raspberrypi.com>  Wed, 17 Jun 2020 10:30:58 +0100

vlc (3.0.11-0+deb10u1) buster-security; urgency=high

  * New upstream release
    - Fix heap-based buffer overflow in hxxx_nall (CVE-2020-13428)

 -- Sebastian Ramacher <sramacher@debian.org>  Mon, 15 Jun 2020 23:08:37 +0200
`,
					Method: models.ChangelogExactMatchStr,
				}},
			},
		},
		{
			packName: "realvnc-vnc-server",
			args: args{
				changelog: `realvnc-vnc (6.7.2.42622) stable; urgency=low

  * Debian package for VNC Server

 -- RealVNC <noreply@realvnc.com>  Wed, 13 May 2020 19:51:40 +0100

`,
				name: "realvnc-vnc-server",
				ver:  "6.7.1.42348",
			},
			expect: expect{
				cveIDs: []DetectedCveID{},
				pack: models.Package{Changelog: &models.Changelog{
					Contents: `realvnc-vnc (6.7.2.42622) stable; urgency=low

  * Debian package for VNC Server

 -- RealVNC <noreply@realvnc.com>  Wed, 13 May 2020 19:51:40 +0100
`,
					Method: models.ChangelogRoughMatchStr,
				}},
			},
		},
	}

	o := newDebian(config.ServerInfo{})
	o.Distro = config.Distro{Family: constant.Raspbian}
	for _, tt := range tests {
		t.Run(tt.packName, func(t *testing.T) {
			cveIDs, pack, _ := o.parseChangelog(tt.args.changelog, tt.args.name, tt.args.ver, models.ChangelogExactMatch)
			if !reflect.DeepEqual(cveIDs, tt.expect.cveIDs) {
				t.Errorf("[%s]->cveIDs: expected: %s, actual: %s", tt.packName, tt.expect.cveIDs, cveIDs)
			}
			if !reflect.DeepEqual(pack.Changelog.Contents, tt.expect.pack.Changelog.Contents) {
				t.Errorf("[%s]->changelog.Contents: expected: %s, actual: %s", tt.packName, tt.expect.pack.Changelog.Contents, pack.Changelog.Contents)
			}
		})
	}
}

func Test_debian_parseInstalledPackages(t *testing.T) {
	tests := []struct {
		name    string
		fields  osTypeInterface
		args    string
		wantBin models.Packages
		wantSrc models.SrcPackages
		wantErr bool
	}{
		{
			name: "debian kernel",
			fields: &debian{
				base: base{
					Distro: config.Distro{Family: constant.Debian},
					osPackages: osPackages{
						Kernel: models.Kernel{
							Release: "6.1.0-18-amd64",
							Version: "6.1.76-1",
						},
					},
				},
			},
			args: `linux-base,ii ,4.9,linux-base,4.9
linux-compiler-gcc-12-x86,ii ,6.1.90-1,linux,6.1.90-1
linux-headers-6.1.0-18-amd64,ii ,6.1.76-1,linux,6.1.76-1
linux-headers-6.1.0-18-common,ii ,6.1.76-1,linux,6.1.76-1
linux-image-6.1.0-18-amd64,ii ,6.1.76-1,linux-signed-amd64,6.1.76+1
linux-image-6.1.0-21-amd64-unsigned,ii ,6.1.90-1,linux,6.1.90-1
linux-image-amd64,ii ,6.1.76-1,linux-signed-amd64,6.1.76+1
linux-kbuild-6.1,ii ,6.1.90-1,linux,6.1.90-1
linux-libc-dev:amd64,ii ,6.1.90-1,linux,6.1.90-1`,
			wantBin: models.Packages{
				"linux-base": models.Package{
					Name:    "linux-base",
					Version: "4.9",
				},
				"linux-headers-6.1.0-18-amd64": models.Package{
					Name:    "linux-headers-6.1.0-18-amd64",
					Version: "6.1.76-1",
				},
				"linux-headers-6.1.0-18-common": models.Package{
					Name:    "linux-headers-6.1.0-18-common",
					Version: "6.1.76-1",
				},
				"linux-image-6.1.0-18-amd64": models.Package{
					Name:    "linux-image-6.1.0-18-amd64",
					Version: "6.1.76-1",
				},
				"linux-image-amd64": models.Package{
					Name:    "linux-image-amd64",
					Version: "6.1.76-1",
				},
			},
			wantSrc: models.SrcPackages{
				"linux-base": models.SrcPackage{
					Name:        "linux-base",
					Version:     "4.9",
					BinaryNames: []string{"linux-base"},
				},
				"linux": models.SrcPackage{
					Name:        "linux",
					Version:     "6.1.76-1",
					BinaryNames: []string{"linux-headers-6.1.0-18-amd64", "linux-headers-6.1.0-18-common"},
				},
				"linux-signed-amd64": models.SrcPackage{
					Name:        "linux-signed-amd64",
					Version:     "6.1.76+1",
					BinaryNames: []string{"linux-image-6.1.0-18-amd64", "linux-image-amd64"},
				},
			},
		},
		{
			name: "ubuntu kernel",
			fields: &debian{
				base: base{
					Distro: config.Distro{Family: constant.Ubuntu},
					osPackages: osPackages{
						Kernel: models.Kernel{
							Release: "5.15.0-69-generic",
						},
					},
				},
			},
			args: `linux-base,ii ,4.5ubuntu9,linux-base,4.5ubuntu9
linux-doc,ii ,5.15.0-107.117,linux,5.15.0-107.117
linux-headers-5.15.0-107,ii ,5.15.0-107.117,linux,5.15.0-107.117
linux-headers-5.15.0-107-generic,ii ,5.15.0-107.117,linux,5.15.0-107.117
linux-headers-5.15.0-69,ii ,5.15.0-69.76,linux,5.15.0-69.76
linux-headers-5.15.0-69-generic,ii ,5.15.0-69.76,linux,5.15.0-69.76
linux-headers-generic,ii ,5.15.0.69.67,linux-meta,5.15.0.69.67
linux-headers-virtual,ii ,5.15.0.69.67,linux-meta,5.15.0.69.67
linux-image-5.15.0-107-generic,ii ,5.15.0-107.117,linux-signed,5.15.0-107.117
linux-image-5.15.0-69-generic,ii ,5.15.0-69.76,linux-signed,5.15.0-69.76
linux-image-virtual,ii ,5.15.0.69.67,linux-meta,5.15.0.69.67
linux-libc-dev:amd64,ii ,5.15.0-107.117,linux,5.15.0-107.117
linux-modules-5.15.0-107-generic,ii ,5.15.0-107.117,linux,5.15.0-107.117
linux-modules-5.15.0-69-generic,ii ,5.15.0-69.76,linux,5.15.0-69.76
linux-modules-extra-5.15.0-107-generic,ii ,5.15.0-107.117,linux,5.15.0-107.117
linux-realtime-tools-5.15.0-1032,ii ,5.15.0-1032.35,linux-realtime,5.15.0-1032.35
linux-tools-5.15.0-1032-realtime,ii ,5.15.0-1032.35,linux-realtime,5.15.0-1032.35
linux-tools-common,ii ,5.15.0-107.117,linux,5.15.0-107.117
linux-tools-realtime,ii ,5.15.0.1032.31,linux-meta-realtime,5.15.0.1032.31
linux-virtual,ii ,5.15.0.69.67,linux-meta,5.15.0.69.67
`,
			wantBin: models.Packages{
				"linux-base": {
					Name:    "linux-base",
					Version: "4.5ubuntu9",
				},
				"linux-headers-5.15.0-69": {
					Name:    "linux-headers-5.15.0-69",
					Version: "5.15.0-69.76",
				},
				"linux-headers-5.15.0-69-generic": {
					Name:    "linux-headers-5.15.0-69-generic",
					Version: "5.15.0-69.76",
				},
				"linux-image-5.15.0-69-generic": {
					Name:    "linux-image-5.15.0-69-generic",
					Version: "5.15.0-69.76",
				},
				"linux-modules-5.15.0-69-generic": {
					Name:    "linux-modules-5.15.0-69-generic",
					Version: "5.15.0-69.76",
				},
			},
			wantSrc: models.SrcPackages{
				"linux-base": {
					Name:        "linux-base",
					Version:     "4.5ubuntu9",
					BinaryNames: []string{"linux-base"},
				},
				"linux": {
					Name:        "linux",
					Version:     "5.15.0-69.76",
					BinaryNames: []string{"linux-headers-5.15.0-69", "linux-headers-5.15.0-69-generic", "linux-modules-5.15.0-69-generic"},
				},
				"linux-signed": {
					Name:        "linux-signed",
					Version:     "5.15.0-69.76",
					BinaryNames: []string{"linux-image-5.15.0-69-generic"},
				},
			},
		},
		{
			name: "with architectures",
			fields: &debian{
				base: base{
					Distro: config.Distro{Family: constant.Debian},
				},
			},
			args: `adduser,ii ,3.152,,3.152,all
dpkg,ii ,1.22.21,,1.22.21,amd64
libc6:amd64,ii ,2.41-12,glibc,2.41-12,amd64
libc6:i386,ii ,2.41-12,glibc,2.41-12,i386
wine32:i386,ii ,10.0~repack-6,wine,10.0~repack-6,i386`,
			wantBin: models.Packages{
				"adduser": {Name: "adduser", Version: "3.152", Arch: "all"},
				"dpkg":    {Name: "dpkg", Version: "1.22.21", Arch: "amd64"},
				"libc6":   {Name: "libc6", Version: "2.41-12", Arch: "amd64"},
				"wine32":  {Name: "wine32", Version: "10.0~repack-6", Arch: "i386"},
			},
			wantSrc: models.SrcPackages{
				"adduser": {Name: "adduser", Version: "3.152", BinaryNames: []string{"adduser"}},
				"dpkg":    {Name: "dpkg", Version: "1.22.21", BinaryNames: []string{"dpkg"}},
				"glibc":   {Name: "glibc", Version: "2.41-12", BinaryNames: []string{"libc6"}},
				"wine":    {Name: "wine", Version: "10.0~repack-6", BinaryNames: []string{"wine32"}},
			},
		},
		{
			name: "native architecture listed after another",
			fields: &debian{
				base: base{
					Distro: config.Distro{Family: constant.Debian},
				},
			},
			args: `dpkg,ii ,1.22.21,,1.22.21,i386
libc6:amd64,ii ,2.41-12,glibc,2.41-12,amd64
libc6:i386,ii ,2.41-12,glibc,2.41-12,i386`,
			wantBin: models.Packages{
				"dpkg":  {Name: "dpkg", Version: "1.22.21", Arch: "i386"},
				"libc6": {Name: "libc6", Version: "2.41-12", Arch: "i386"},
			},
			wantSrc: models.SrcPackages{
				"dpkg":  {Name: "dpkg", Version: "1.22.21", BinaryNames: []string{"dpkg"}},
				"glibc": {Name: "glibc", Version: "2.41-12", BinaryNames: []string{"libc6"}},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bin, src, err := tt.fields.parseInstalledPackages(tt.args)
			if (err != nil) != tt.wantErr {
				t.Errorf("debian.parseInstalledPackages() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if diff := gocmp.Diff(bin, tt.wantBin); diff != "" {
				t.Errorf("debian.parseInstalledPackages()  bin: (-got +want):%s\n", diff)
			}
			if diff := gocmp.Diff(src, tt.wantSrc, gocmpopts.SortSlices(func(i, j string) bool {
				return cmp.Less(i, j)
			})); diff != "" {
				t.Errorf("debian.parseInstalledPackages() src: (-got +want):%s\n", diff)
			}
		})
	}
}

func TestParseCheckRestartTrixie(t *testing.T) {
	stdout := `8 non-ignored program(s) or unit(s) need restarting (see checkrestart(8))
The following systemd units started programmes that are using deleted files:
apache2.service:
	Program /usr/sbin/apache2 (PID: 1007, CMDLINE: '/usr/sbin/apache2 -k start')
	Deleted Program /usr/sbin/apache2 (PID: 1189)
custom-worker.service:
	Script /opt/worker's app/run (PID: 2000, EXE: '/usr/bin/python3', CMDLINE: 'python3 /opt/worker/run')
unpackaged.service:
	Program /opt/unpackaged (PID: 2001)
The following packages provided processes that are using deleted files and might be restartable via systemd:
openssh-server:arm64:
	Program /usr/sbin/sshd (PID: 3000, CMDLINE: 'sshd: user [priv]')
The following packages provided processes that are using deleted files and might be restarted by an initscript:
cron:
	Program /usr/sbin/cron (PID: 4000)
The following are using deleted files but there is no suggested way to restart them:
bash:
	Program /usr/bin/bash (PID: 5000, CMDLINE: '-bash')
Unpackaged: local-worker:
	Program /opt/local-worker (PID: 5001)
Systemd commands:
systemctl try-restart apache2.service
Init script commands:
service cron restart # suggested - from package:cron
`
	var paths []string
	lookup := func(in []string) ([]string, error) {
		paths = append(paths, in...)
		switch in[0] {
		case "/usr/sbin/apache2":
			return []string{"apache2-bin"}, nil
		case "/opt/worker's app/run":
			return []string{"worker"}, nil
		case "/opt/unpackaged":
			return nil, nil
		default:
			t.Fatalf("unexpected package lookup: %v", in)
			return nil, nil
		}
	}
	got, services, err := newDebian(config.ServerInfo{}).parseCheckRestart(stdout, lookup)
	if err != nil {
		t.Fatal(err)
	}
	want := models.NewPackages(
		models.Package{Name: "apache2-bin", NeedRestartProcs: []models.NeedRestartProcess{
			{PID: "1007", Path: "/usr/sbin/apache2", ServiceName: "apache2.service", InitSystem: systemd, HasInit: true},
			{PID: "1189", Path: "/usr/sbin/apache2", ServiceName: "apache2.service", InitSystem: systemd, HasInit: true},
		}},
		models.Package{Name: "worker", NeedRestartProcs: []models.NeedRestartProcess{
			{PID: "2000", Path: "/opt/worker's app/run", ServiceName: "custom-worker.service", InitSystem: systemd, HasInit: true},
		}},
		models.Package{Name: "openssh-server", NeedRestartProcs: []models.NeedRestartProcess{
			{PID: "3000", Path: "/usr/sbin/sshd", HasInit: true},
		}},
		models.Package{Name: "cron", NeedRestartProcs: []models.NeedRestartProcess{
			{PID: "4000", Path: "/usr/sbin/cron", ServiceName: "cron", HasInit: true},
		}},
		models.Package{Name: "bash", NeedRestartProcs: []models.NeedRestartProcess{
			{PID: "5000", Path: "/usr/bin/bash", HasInit: false},
		}},
	)
	if diff := gocmp.Diff(want, got); diff != "" {
		t.Errorf("packages mismatch (-want +got):\n%s", diff)
	}
	if len(services) != 0 {
		t.Errorf("unexpected unknown services: %v", services)
	}
	if wantPaths := []string{"/usr/sbin/apache2", "/usr/sbin/apache2", "/opt/worker's app/run", "/opt/unpackaged"}; !reflect.DeepEqual(paths, wantPaths) {
		t.Errorf("looked up %v, want %v", paths, wantPaths)
	}
}

func TestParseCheckRestartTrixieLookupError(t *testing.T) {
	stdout := "The following systemd units started programmes that are using deleted files:\ncron.service:\n\tProgram /usr/sbin/cron (PID: 626)"
	_, _, err := newDebian(config.ServerInfo{}).parseCheckRestart(stdout, func([]string) ([]string, error) {
		return nil, os.ErrPermission
	})
	if !errors.Is(err, os.ErrPermission) {
		t.Fatalf("expected package lookup permission error, got %v", err)
	}
}

func TestParseCheckRestartTrixieMalformed(t *testing.T) {
	stdout := `Program /orphan (PID: 100)
The following systemd units started programmes that are using deleted files:
cron.service:
	Program /usr/sbin/cron
	Program /usr/sbin/cron (PID: invalid)
	Program /usr/sbin/cron (PID: 626
	Program <unknown: PID: 627> (PID: 627)
`
	got, _, err := newDebian(config.ServerInfo{}).parseCheckRestart(stdout, func(in []string) ([]string, error) {
		t.Fatalf("unexpected package lookup for malformed output: %v", in)
		return nil, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Errorf("unexpected packages: %v", got)
	}
}

func TestCheckRestartExitStatus(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("local scanner commands require /bin/sh")
	}
	for _, tt := range []struct {
		status  int
		stdout  string
		wantErr bool
		wantPID string
	}{
		{status: 0, stdout: "0 non-ignored program(s) or unit(s) need restarting"},
		{status: 1, stdout: "The following systemd units started programmes that are using deleted files:\napache2.service:\n\tProgram /usr/sbin/apache2 (PID: 1007)", wantPID: "1007"},
		{status: 3, stdout: "checkrestart failed", wantErr: true},
	} {
		t.Run(fmt.Sprint(tt.status), func(t *testing.T) {
			dir := t.TempDir()
			for name, script := range map[string]string{
				"stat":         "#!/bin/sh\nprintf '%s\\n' systemd\n",
				"checkrestart": "#!/bin/sh\nprintf '%s\\n' \"$CHECKRESTART_OUTPUT\"\nexit \"$CHECKRESTART_STATUS\"\n",
				"dpkg":         "#!/bin/sh\nprintf '%s\\n' 'apache2-bin: /usr/sbin/apache2'\n",
			} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("PATH", dir)
			t.Setenv("CHECKRESTART_STATUS", fmt.Sprint(tt.status))
			t.Setenv("CHECKRESTART_OUTPUT", tt.stdout)
			d := newDebian(config.ServerInfo{Host: "localhost", Port: "local", User: "root"})
			d.Packages = models.NewPackages(models.Package{Name: "apache2-bin", Version: "2.4"})
			err := d.checkrestart()
			if (err != nil) != tt.wantErr {
				t.Fatalf("checkrestart() error = %v, wantErr %v", err, tt.wantErr)
			}
			want := models.Package{Name: "apache2-bin", Version: "2.4"}
			if tt.wantPID != "" {
				want.NeedRestartProcs = []models.NeedRestartProcess{{PID: tt.wantPID, Path: "/usr/sbin/apache2", ServiceName: "apache2.service", InitSystem: systemd, HasInit: true}}
			}
			if diff := gocmp.Diff(want, d.Packages["apache2-bin"]); diff != "" {
				t.Errorf("package mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func testDebianGetOwnerPkgsQuotesPaths(t *testing.T, container bool) {
	if runtime.GOOS == "windows" {
		t.Skip("local scanner commands require /bin/sh")
	}
	dir := t.TempDir()
	argsFile := filepath.Join(dir, "args")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$DPKG_ARGS_FILE\"\nprintf '%s\\n' 'worker: /opt/worker'\n"
	if err := os.WriteFile(filepath.Join(dir, "dpkg"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	t.Setenv("DPKG_ARGS_FILE", argsFile)
	d := newDebian(config.ServerInfo{Host: "localhost", Port: "local", User: "root"})
	if container {
		d.ServerInfo.Container = config.Container{ContainerID: "test"}
		// Stand in for docker exec, preserving the nested shell invocation.
		if err := os.WriteFile(filepath.Join(dir, "docker"), []byte("#!/bin/sh\nshift 4\nexec \"$@\"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	paths := []string{"/opt/worker's app/run", "/opt/$(not-a-command);`also-not-a-command`"}
	got, err := d.getOwnerPkgs(paths)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, []string{"worker"}) {
		t.Errorf("owner packages = %v, want [worker]", got)
	}
	args, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	if want := "-S\n" + strings.Join(paths, "\n") + "\n"; string(args) != want {
		t.Errorf("dpkg arguments = %q, want %q", args, want)
	}
}

func TestDebianGetOwnerPkgsQuotesPaths(t *testing.T) {
	t.Run("local", func(t *testing.T) { testDebianGetOwnerPkgsQuotesPaths(t, false) })
	t.Run("container", func(t *testing.T) { testDebianGetOwnerPkgsQuotesPaths(t, true) })
}

package scanner

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/future-architect/vuls/config"
	"github.com/future-architect/vuls/logging"
	"github.com/future-architect/vuls/models"
)

func TestScanKernelBuild(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the commands are shell scripts here")
	}

	const release = "6.12.38+deb13-amd64"
	tests := []struct {
		name      string
		files     map[string]string
		release   string
		container bool
		want      models.Kernel
	}{
		{
			name: "all",
			files: map[string]string{
				"/proc/modules": "ext4 1048576 1 - Live 0x0000000000000000\n",
				"/lib/modules/6.12.38+deb13-amd64/modules.builtin": "kernel/fs/fuse/fuse.ko\n",
				"/boot/config-6.12.38+deb13-amd64":                 "CONFIG_EXT4_FS=m\n",
			},
			release: release,
			want:    models.Kernel{Release: release, Arch: "x86_64", Modules: []string{"ext4"}, BuiltinModules: []string{"kernel/fs/fuse/fuse.ko"}, Config: map[string]string{"CONFIG_EXT4_FS": "m"}},
		},
		{
			name: "the running kernel's own configuration first",
			files: map[string]string{
				"/proc/config.gz":                  "CONFIG_EXT4_FS=y\n",
				"/boot/config-6.12.38+deb13-amd64": "CONFIG_EXT4_FS=m\n",
			},
			release: release,
			want:    models.Kernel{Release: release, Arch: "x86_64", Config: map[string]string{"CONFIG_EXT4_FS": "y"}},
		},
		{
			name: "the next configuration after an empty one, and no module loaded",
			files: map[string]string{
				"/proc/modules":                           "",
				"/boot/config-6.12.38+deb13-amd64":        "",
				"/lib/modules/6.12.38+deb13-amd64/config": "CONFIG_EXT4_FS=m\n",
			},
			release: release,
			want:    models.Kernel{Release: release, Arch: "x86_64", Modules: []string{}, Config: map[string]string{"CONFIG_EXT4_FS": "m"}},
		},
		{
			name:    "nothing can be read",
			release: release,
			want:    models.Kernel{Release: release, Arch: "x86_64"},
		},
		{
			name: "a release that is no file name",
			files: map[string]string{
				"/proc/modules":                    "",
				"/proc/config.gz":                  "CONFIG_EXT4_FS=y\n",
				"/lib/modules/6.1/modules.builtin": "kernel/fs/fuse/fuse.ko\n",
			},
			release: "6.1/modules.builtin; echo",
			want:    models.Kernel{Release: "6.1/modules.builtin; echo", Arch: "x86_64", Modules: []string{}, Config: map[string]string{"CONFIG_EXT4_FS": "y"}},
		},
		{
			name:      "container",
			files:     map[string]string{"/proc/modules": "ext4 1048576 1 - Live 0x0000000000000000\n"},
			release:   release,
			container: true,
			want:      models.Kernel{Release: release},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			for name, content := range tt.files {
				path := filepath.Join(root, "files", name)
				if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(content), 0600); err != nil {
					t.Fatal(err)
				}
			}
			bin := filepath.Join(root, "bin")
			if err := os.Mkdir(bin, 0700); err != nil {
				t.Fatal(err)
			}
			for name, script := range map[string]string{
				"uname": "#!/bin/sh\necho x86_64\n",
				"cat":   fmt.Sprintf("#!/bin/sh\nexec /bin/cat '%s'\"$1\"\n", filepath.Join(root, "files")),
				"cut":   fmt.Sprintf("#!/bin/sh\nexec /usr/bin/cut -d \"$2\" -f \"$4\" '%s'\"$5\"\n", filepath.Join(root, "files")),
				"zcat":  fmt.Sprintf("#!/bin/sh\nexec /bin/cat '%s'\"$1\"\n", filepath.Join(root, "files")),
			} {
				if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0700); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("PATH", fmt.Sprintf("%s%c%s", bin, os.PathListSeparator, os.Getenv("PATH")))

			l := &base{}
			l.log = logging.NewNormalLogger()
			info := config.ServerInfo{Port: "local", Host: "localhost"}
			if tt.container {
				info.Container = config.Container{ContainerID: "0123", Name: "app"}
			}
			l.setServerInfo(info)

			got := models.Kernel{Release: tt.release}
			l.scanKernelBuild(&got)
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("scanKernelBuild() = %#v, want %#v", got, tt.want)
			}
		})
	}
}

func TestParseProcModules(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		want    []string
		wantErr bool
	}{
		{
			name: "modules",
			in: `nf_conntrack 172032 1 xt_conntrack, Live 0x0000000000000000
ath12k 1048576 0 - Live 0x0000000000000000

`,
			want: []string{"nf_conntrack", "ath12k"},
		},
		{
			name: "no module loaded",
			in:   "",
			want: []string{},
		},
		{
			name:    "a line too long to read",
			in:      fmt.Sprintf("ext4 1 0 - Live 0x0\n%s\nxfs 1 0 - Live 0x0\n", strings.Repeat("x", 64*1024)),
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseProcModules(tt.in)
			if (err != nil) != tt.wantErr {
				t.Fatalf("parseProcModules() error = %v, wantErr %v", err, tt.wantErr)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("parseProcModules() = %#v, want %#v", got, tt.want)
			}
		})
	}
}

func TestParseModulesBuiltin(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		want    []string
		wantErr bool
	}{
		{
			name: "modules",
			in:   "kernel/fs/ext4/ext4.ko\n\nkernel/net/ipv4/tcp_cubic.ko\n",
			want: []string{"kernel/fs/ext4/ext4.ko", "kernel/net/ipv4/tcp_cubic.ko"},
		},
		{
			name: "no module built in",
			in:   "",
			want: []string{},
		},
		{
			name:    "a line too long to read",
			in:      fmt.Sprintf("kernel/fs/ext4/ext4.ko\n%s\n", strings.Repeat("x", 64*1024)),
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseModulesBuiltin(tt.in)
			if (err != nil) != tt.wantErr {
				t.Fatalf("parseModulesBuiltin() error = %v, wantErr %v", err, tt.wantErr)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("parseModulesBuiltin() = %#v, want %#v", got, tt.want)
			}
		})
	}
}

func TestParseKernelConfig(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		want    map[string]string
		wantErr bool
	}{
		{
			name: "configuration",
			in: `#
# Automatically generated file; DO NOT EDIT.
#
CONFIG_CC_VERSION_TEXT="gcc (GCC) 14.2.0"
CONFIG_NET=y
CONFIG_ATH12K=m
# CONFIG_F2FS_FS is not set
CONFIG_HZ=250
CONFIG_CMDLINE="console=ttyS0 init=\"/sbin/my init\" path=C:\\x"
CONFIG_EMPTY=""
# General setup
`,
			want: map[string]string{
				"CONFIG_CC_VERSION_TEXT": "gcc (GCC) 14.2.0",
				"CONFIG_NET":             "y",
				"CONFIG_ATH12K":          "m",
				"CONFIG_F2FS_FS":         "n",
				"CONFIG_HZ":              "250",
				"CONFIG_CMDLINE":         `console=ttyS0 init="/sbin/my init" path=C:\x`,
				"CONFIG_EMPTY":           "",
			},
		},
		{
			name:    "an empty file",
			in:      "",
			wantErr: true,
		},
		{
			name:    "a line too long to read",
			in:      fmt.Sprintf("CONFIG_NET=y\nCONFIG_CMDLINE=\"%s\"\nCONFIG_ATH12K=m\n", strings.Repeat("x", 1024*1024)),
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseKernelConfig(tt.in)
			if (err != nil) != tt.wantErr {
				t.Fatalf("parseKernelConfig() error = %v, wantErr %v", err, tt.wantErr)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("parseKernelConfig() = %v, want %v", got, tt.want)
			}
		})
	}
}

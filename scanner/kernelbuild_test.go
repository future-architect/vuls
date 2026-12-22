package scanner

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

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

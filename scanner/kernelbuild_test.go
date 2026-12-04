package scanner

import (
	"reflect"
	"testing"
)

func TestParseProcModules(t *testing.T) {
	in := `nf_conntrack 172032 1 xt_conntrack, Live 0x0000000000000000
ath12k 1048576 0 - Live 0x0000000000000000

`
	want := []string{"nf_conntrack", "ath12k"}
	if got := parseProcModules(in); !reflect.DeepEqual(got, want) {
		t.Errorf("parseProcModules() = %v, want %v", got, want)
	}
}

func TestParseModulesBuiltin(t *testing.T) {
	in := "kernel/fs/ext4/ext4.ko\n\nkernel/net/ipv4/tcp_cubic.ko\n"
	want := []string{"kernel/fs/ext4/ext4.ko", "kernel/net/ipv4/tcp_cubic.ko"}
	if got := parseModulesBuiltin(in); !reflect.DeepEqual(got, want) {
		t.Errorf("parseModulesBuiltin() = %v, want %v", got, want)
	}
}

func TestParseKernelConfig(t *testing.T) {
	in := `#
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
`
	want := map[string]string{
		"CONFIG_CC_VERSION_TEXT": "gcc (GCC) 14.2.0",
		"CONFIG_NET":             "y",
		"CONFIG_ATH12K":          "m",
		"CONFIG_F2FS_FS":         "n",
		"CONFIG_HZ":              "250",
		"CONFIG_CMDLINE":         `console=ttyS0 init="/sbin/my init" path=C:\x`,
		"CONFIG_EMPTY":           "",
	}
	if got := parseKernelConfig(in); !reflect.DeepEqual(got, want) {
		t.Errorf("parseKernelConfig() = %v, want %v", got, want)
	}
}

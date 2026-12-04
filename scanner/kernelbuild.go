package scanner

import (
	"bufio"
	"fmt"
	"regexp"
	"strings"

	"github.com/future-architect/vuls/models"
)

var kernelReleaseRegexp = regexp.MustCompile(`^[A-Za-z0-9._+~-]+$`)

// scanKernelBuild collects what tells which parts of the running kernel are
// built and loaded: the machine hardware name, the loaded modules, the
// modules built in and the configuration the kernel was built with. These let
// a kernel CVE be told apart from code the host does not run. A piece that
// cannot be read is logged and left empty; none of it is needed to scan.
func (l *base) scanKernelBuild(kernel *models.Kernel) {
	if r := l.exec("uname -m", noSudo); r.isSuccess() {
		kernel.Arch = strings.TrimSpace(r.Stdout)
	} else {
		l.log.Warnf("Failed to get the machine hardware name: %s", r)
	}

	if r := l.exec("cat /proc/modules", noSudo); r.isSuccess() {
		kernel.Modules = parseProcModules(r.Stdout)
	} else {
		l.log.Warnf("Failed to get the loaded kernel modules: %s", r)
	}

	if !kernelReleaseRegexp.MatchString(kernel.Release) {
		l.log.Warnf("Skip collecting the built-in modules and the kernel configuration of an unexpected kernel release: %q", kernel.Release)
		return
	}

	if r := l.exec(fmt.Sprintf("cat /lib/modules/%s/modules.builtin", kernel.Release), noSudo); r.isSuccess() {
		kernel.BuiltinModules = parseModulesBuiltin(r.Stdout)
	} else {
		l.log.Warnf("Failed to get the built-in kernel modules: %s", r)
	}

	// /proc/config.gz is there when the kernel has CONFIG_IKCONFIG_PROC, as
	// kernels without /boot/config-<release> (WSL, some containers) often do.
	if r := l.exec(fmt.Sprintf("cat /boot/config-%s", kernel.Release), noSudo); r.isSuccess() {
		kernel.Config = parseKernelConfig(r.Stdout)
	} else if r := l.exec("zcat /proc/config.gz", noSudo); r.isSuccess() {
		kernel.Config = parseKernelConfig(r.Stdout)
	} else {
		l.log.Warnf("Failed to get the kernel configuration: %s", r)
	}
}

// parseProcModules returns the module names of /proc/modules, the first field
// of each line.
func parseProcModules(stdout string) []string {
	var mods []string
	s := bufio.NewScanner(strings.NewReader(stdout))
	for s.Scan() {
		if fs := strings.Fields(s.Text()); len(fs) > 0 {
			mods = append(mods, fs[0])
		}
	}
	return mods
}

// parseModulesBuiltin returns the entries of modules.builtin, one to a line.
func parseModulesBuiltin(stdout string) []string {
	var mods []string
	s := bufio.NewScanner(strings.NewReader(stdout))
	for s.Scan() {
		if line := strings.TrimSpace(s.Text()); line != "" {
			mods = append(mods, line)
		}
	}
	return mods
}

// parseKernelConfig reads a kernel .config: CONFIG_FOO=y as "y", a quoted
// value without its quotes, and "# CONFIG_FOO is not set" as "n".
func parseKernelConfig(stdout string) map[string]string {
	config := make(map[string]string)
	s := bufio.NewScanner(strings.NewReader(stdout))
	s.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if name, ok := strings.CutPrefix(line, "# "); ok {
			if sym, ok := strings.CutSuffix(name, " is not set"); ok && strings.HasPrefix(sym, "CONFIG_") {
				config[sym] = "n"
			}
			continue
		}
		sym, value, ok := strings.Cut(line, "=")
		if !ok || !strings.HasPrefix(sym, "CONFIG_") {
			continue
		}
		config[sym] = strings.Trim(value, `"`)
	}
	return config
}

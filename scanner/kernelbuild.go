package scanner

import (
	"bufio"
	"fmt"
	"regexp"
	"strings"

	"golang.org/x/xerrors"

	"github.com/future-architect/vuls/models"
)

var kernelReleaseRegexp = regexp.MustCompile(`^[A-Za-z0-9._+~-]+$`)

// scanKernelBuild collects what tells which parts of the running kernel are
// built and loaded: the machine hardware name, the loaded modules, the
// modules built in and the configuration the kernel was built with. These let
// a kernel CVE be told apart from code the host does not run. A piece that
// cannot be read whole is logged and left unset, which the result tells from
// one read as empty; none of it is needed to scan.
// Containers run the host's kernel, which the host's own scan records.
func (l *base) scanKernelBuild(kernel *models.Kernel) {
	if l.getServerInfo().IsContainer() {
		return
	}

	if r := l.exec("uname -m", noSudo); r.isSuccess() {
		kernel.Arch = strings.TrimSpace(r.Stdout)
	} else {
		l.log.Warnf("Failed to get the machine hardware name: %s", r)
	}

	// Only the names: root reads the addresses of the modules too, and the output
	// of a command goes to the debug log.
	if r := l.exec("cut -d ' ' -f 1 /proc/modules", noSudo); r.isSuccess() {
		mods, err := parseProcModules(r.Stdout)
		if err != nil {
			l.log.Warnf("Failed to parse /proc/modules: %s", err)
		}
		kernel.Modules = mods
	} else {
		l.log.Warnf("Failed to get the loaded kernel modules: %s", r)
	}

	// /proc/config.gz, there when the kernel has CONFIG_IKCONFIG_PROC, is the
	// configuration of the running kernel itself. The files are of the kernel
	// installed under its release, which may have been replaced since the boot.
	// Fedora and ostree-based systems may have only the one beside the modules.
	configCmds := []string{"zcat /proc/config.gz"}
	if kernelReleaseRegexp.MatchString(kernel.Release) {
		configCmds = append(configCmds,
			fmt.Sprintf("cat /boot/config-%s", kernel.Release),
			fmt.Sprintf("cat /lib/modules/%s/config", kernel.Release),
		)

		if r := l.exec(fmt.Sprintf("cat /lib/modules/%s/modules.builtin", kernel.Release), noSudo); r.isSuccess() {
			mods, err := parseModulesBuiltin(r.Stdout)
			if err != nil {
				l.log.Warnf("Failed to parse /lib/modules/%s/modules.builtin: %s", kernel.Release, err)
			}
			kernel.BuiltinModules = mods
		} else {
			l.log.Warnf("Failed to get the built-in kernel modules: %s", r)
		}
	} else {
		l.log.Warnf("Skip the files of an unexpected kernel release: %q", kernel.Release)
	}

	var errs []string
	for _, c := range configCmds {
		r := l.exec(c, noSudo)
		if !r.isSuccess() {
			errs = append(errs, fmt.Sprintf("%s: exit status %d: %s", c, r.ExitStatus, strings.TrimSpace(r.Stderr)))
			continue
		}
		config, err := parseKernelConfig(r.Stdout)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %s", c, err))
			continue
		}
		kernel.Config = config
		return
	}
	l.log.Warnf("Failed to get the kernel configuration: %s", strings.Join(errs, ", "))
}

// parseProcModules returns the module names of /proc/modules, the first field
// of each line. No module loaded gives an empty, non-nil slice.
func parseProcModules(stdout string) ([]string, error) {
	mods := []string{}
	s := bufio.NewScanner(strings.NewReader(stdout))
	for s.Scan() {
		if fs := strings.Fields(s.Text()); len(fs) > 0 {
			mods = append(mods, fs[0])
		}
	}
	if err := s.Err(); err != nil {
		return nil, xerrors.Errorf("Failed to read the lines: %w", err)
	}
	return mods, nil
}

// parseModulesBuiltin returns the entries of modules.builtin, one to a line.
// No module built in gives an empty, non-nil slice.
func parseModulesBuiltin(stdout string) ([]string, error) {
	mods := []string{}
	s := bufio.NewScanner(strings.NewReader(stdout))
	for s.Scan() {
		if line := strings.TrimSpace(s.Text()); line != "" {
			mods = append(mods, line)
		}
	}
	if err := s.Err(); err != nil {
		return nil, xerrors.Errorf("Failed to read the lines: %w", err)
	}
	return mods, nil
}

// parseKernelConfig reads a kernel .config: CONFIG_FOO=y as "y", a quoted
// value unquoted, and "# CONFIG_FOO is not set" as "n". A .config always has
// symbols, so one without any is an error.
func parseKernelConfig(stdout string) (map[string]string, error) {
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
		config[sym] = unquoteKconfig(value)
	}
	if err := s.Err(); err != nil {
		return nil, xerrors.Errorf("Failed to read the lines: %w", err)
	}
	if len(config) == 0 {
		return nil, xerrors.New("no CONFIG_ symbol")
	}
	return config, nil
}

// unquoteKconfig returns a string value of a .config without its quotes and
// with the \" and \\ Kconfig escapes inside them undone. Anything else is
// returned as it is.
func unquoteKconfig(value string) string {
	inner, ok := strings.CutPrefix(value, `"`)
	if !ok {
		return value
	}
	inner, ok = strings.CutSuffix(inner, `"`)
	if !ok {
		return value
	}
	var b strings.Builder
	for i := 0; i < len(inner); i++ {
		if inner[i] == '\\' && i+1 < len(inner) && (inner[i+1] == '"' || inner[i+1] == '\\') {
			i++
		}
		b.WriteByte(inner[i])
	}
	return b.String()
}

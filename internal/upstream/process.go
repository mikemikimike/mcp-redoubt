package upstream

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/Oscarbol09/mcp-redoubt/internal/envelope"
)

func commandBase(binary string) string {
	return strings.ToLower(filepath.Base(strings.ReplaceAll(strings.TrimSpace(binary), "\\", "/")))
}

// A basename allowlist intentionally permits PATH lookup. Qualified entries
// instead compare canonical executable paths and return that same resolved
// binary for execution, avoiding a second PATH/symlink lookup after validation.
func prepareCommand(spec CommandSpec) (string, error) {
	if strings.TrimSpace(spec.Binary) == "" || strings.ContainsRune(spec.Binary, 0) {
		return "", fmt.Errorf("%w: empty or invalid binary", envelope.ErrInvalidCommand)
	}
	if _, forbidden := forbiddenShellBinaries[commandBase(spec.Binary)]; forbidden {
		return "", fmt.Errorf("%w: shell wrapper is not permitted", envelope.ErrInvalidCommand)
	}
	if err := validateInjectedEnvironment(spec.Env); err != nil {
		return "", err
	}
	if len(spec.AllowedBinaries) == 0 {
		return spec.Binary, nil
	}
	for _, entry := range spec.AllowedBinaries {
		entry = strings.TrimSpace(entry)
		if entry != "" && !strings.ContainsAny(entry, `/\`) && commandBase(entry) == commandBase(spec.Binary) {
			return spec.Binary, nil
		}
	}
	resolved, err := resolveExecutable(spec.Binary)
	if err != nil {
		return "", fmt.Errorf("%w: resolve binary: %v", envelope.ErrInvalidCommand, err)
	}
	if _, forbidden := forbiddenShellBinaries[commandBase(resolved)]; forbidden {
		return "", fmt.Errorf("%w: resolved shell wrapper is not permitted", envelope.ErrInvalidCommand)
	}
	for _, entry := range spec.AllowedBinaries {
		entry = strings.TrimSpace(entry)
		if !strings.ContainsAny(entry, `/\`) {
			continue
		}
		candidate, resolveErr := resolveExecutable(entry)
		if resolveErr != nil {
			continue // An unavailable entry cannot grant permission.
		}
		if resolved == candidate || (runtime.GOOS == "windows" && strings.EqualFold(resolved, candidate)) {
			return resolved, nil
		}
	}
	return "", fmt.Errorf("%w: binary is not in allowlist", envelope.ErrInvalidCommand)
}

func resolveExecutable(binary string) (string, error) {
	path, err := exec.LookPath(binary)
	if err != nil {
		return "", err
	}
	path, err = filepath.Abs(path)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(path)
}

func environmentKey(key string) string {
	if runtime.GOOS == "windows" {
		return strings.ToUpper(key)
	}
	return key
}

func validateInjectedEnvironment(injected map[string]string) error {
	seen := make(map[string]struct{}, len(injected))
	for key, value := range injected {
		if key == "" || strings.ContainsAny(key, "=\x00") || strings.ContainsRune(value, 0) {
			return fmt.Errorf("%w: invalid injected environment entry", envelope.ErrInvalidCommand)
		}
		upper := strings.ToUpper(key)
		forbidden := strings.HasPrefix(upper, "LD_") || strings.HasPrefix(upper, "DYLD_")
		switch upper {
		case "PATH", "PATHEXT", "COMSPEC", "SYSTEMROOT", "WINDIR",
			"NODE_OPTIONS", "NODE_PATH", "NODE_REPL_EXTERNAL_MODULE",
			"PYTHONSTARTUP", "PYTHONPATH", "PYTHONHOME",
			"BASH_ENV", "ENV", "RUBYOPT", "RUBYLIB", "PERL5OPT", "PERL5LIB", "PERLLIB",
			"JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS",
			"DOTNET_STARTUP_HOOKS", "DOTNET_ADDITIONAL_DEPS", "GCONV_PATH", "LIBPATH", "SHLIB_PATH":
			forbidden = true
		}
		if forbidden {
			return fmt.Errorf("%w: unsafe injected environment variable %q", envelope.ErrInvalidCommand, key)
		}
		identity := environmentKey(key)
		if _, duplicate := seen[identity]; duplicate {
			return fmt.Errorf("%w: duplicate injected environment identity", envelope.ErrInvalidCommand)
		}
		seen[identity] = struct{}{}
	}
	return nil
}

func commandEnvironment(parent []string, injected map[string]string) ([]string, error) {
	if err := validateInjectedEnvironment(injected); err != nil {
		return nil, err
	}
	allowed := map[string]bool{
		"PATH": true, "HOME": true, "USERPROFILE": true, "LANG": true,
		"LC_ALL": true, "LC_CTYPE": true, "TMPDIR": true, "TEMP": true, "TMP": true,
	}
	if runtime.GOOS == "windows" {
		// Windows and common package launchers need these non-secret OS paths.
		for _, key := range []string{"SYSTEMROOT", "WINDIR", "APPDATA", "LOCALAPPDATA"} {
			allowed[key] = true
		}
	}
	selected := make(map[string]string)
	for _, entry := range parent {
		key, _, ok := strings.Cut(entry, "=")
		if identity := environmentKey(key); ok && allowed[identity] {
			selected[identity] = entry
		}
	}
	for key, value := range injected {
		selected[environmentKey(key)] = key + "=" + value
	}
	keys := make([]string, 0, len(selected))
	for key := range selected {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	env := make([]string, 0, len(keys)) // Non-nil even when empty: never inherit implicitly.
	for _, key := range keys {
		env = append(env, selected[key])
	}
	return env, nil
}

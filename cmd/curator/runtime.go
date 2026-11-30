package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/relux-works/archon/internal/config"
	"github.com/relux-works/archon/internal/envregistry"
)

func (c cli) cmdRuntime(args []string) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(c.stderr, "curator: runtime needs a subcommand: guide | list | set | enable | disable | unset")
		return exitUsage
	}
	if wantsHelp(args) {
		_, _ = fmt.Fprint(c.stdout, "usage: curator runtime <guide|list|set|enable|disable|unset> [arguments]\n\nRequires the global config: "+configNotFoundHint+".\n")
		return exitOK
	}
	cfg, code := c.loadConfig()
	if code != exitOK {
		return code
	}
	switch args[0] {
	case "guide":
		return c.cmdRuntimeGuide(cfg, args[1:])
	case "list":
		return c.cmdRuntimeList(cfg, args[1:])
	case "set":
		return c.cmdRuntimeSet(cfg, args[1:])
	case "enable":
		return c.cmdRuntimeToggle(cfg, args[1:], true)
	case "disable":
		return c.cmdRuntimeToggle(cfg, args[1:], false)
	case "unset":
		return c.cmdRuntimeUnset(cfg, args[1:])
	}
	_, _ = fmt.Fprintf(c.stderr, "curator: unknown runtime subcommand %q\n", args[0])
	return exitUsage
}

func (c cli) binaryAvailable(binary string) bool {
	if binary == "" {
		return false
	}
	if strings.ContainsRune(binary, os.PathSeparator) || filepath.IsAbs(binary) {
		info, err := os.Stat(binary)
		return err == nil && !info.IsDir() && info.Mode()&0111 != 0
	}
	if c.providerPathOverride == nil {
		_, err := exec.LookPath(binary)
		return err == nil
	}
	for _, dir := range filepath.SplitList(*c.providerPathOverride) {
		if dir == "" {
			continue
		}
		path := filepath.Join(dir, binary)
		info, err := os.Stat(path)
		if err == nil && !info.IsDir() && info.Mode()&0111 != 0 {
			return true
		}
	}
	return false
}

type runtimeGuideHarness struct {
	ID                       string                `json:"id"`
	Alias                    string                `json:"alias,omitempty"`
	Enabled                  bool                  `json:"enabled"`
	Configured               bool                  `json:"configured"`
	Binary                   string                `json:"binary"`
	BinaryAvailable          bool                  `json:"binary_available"`
	Adapter                  string                `json:"adapter"`
	CredentialStore          string                `json:"credential_store"`
	EffectiveCredentialStore string                `json:"effective_credential_store"`
	AllowedModels            []config.RuntimeModel `json:"allowed_models"`
	Notes                    string                `json:"notes,omitempty"`
}

func (c cli) runtimeGuide(cfg *config.Config, all bool) ([]runtimeGuideHarness, map[string][]string) {
	ids := make([]string, 0, len(envregistry.Registry))
	for _, a := range envregistry.Registry {
		ids = append(ids, a.ID)
	}
	sort.Strings(ids)
	entries := []runtimeGuideHarness{}
	tiers := make(map[string][]string, len(config.RuntimeModelTiers))
	for _, tier := range config.RuntimeModelTiers {
		tiers[tier] = []string{}
	}
	for _, id := range ids {
		rt, configured := cfg.Runtimes[id]
		if !all && (!configured || !rt.Enabled) {
			continue
		}
		a, _ := envregistry.ByID(id)
		binary := rt.Binary
		if binary == "" && len(a.Probe) > 0 {
			binary = a.Probe[0]
		}
		adapter := rt.Adapter
		if adapter == "" {
			adapter = id
		}
		alias := ""
		aliases := make([]string, 0, len(envregistry.EnvAliases))
		for name, target := range envregistry.EnvAliases {
			if target == id {
				aliases = append(aliases, name)
			}
		}
		sort.Strings(aliases)
		if len(aliases) > 0 {
			alias = aliases[0]
		}
		store := envregistry.CredentialStoreNative
		if profiles := cfg.Env.CredentialStore[envregistry.CredentialStoreDefaultProfile]; profiles != nil && profiles[id] != "" {
			store = profiles[id]
		} else if configured && rt.CredentialStore != "" {
			store = rt.CredentialStore
		}
		allowedModels := rt.AllowedModels
		if allowedModels == nil {
			allowedModels = []config.RuntimeModel{}
		}
		entry := runtimeGuideHarness{
			ID:                       id,
			Alias:                    alias,
			Enabled:                  configured && rt.Enabled,
			Configured:               configured,
			Binary:                   binary,
			BinaryAvailable:          c.binaryAvailable(binary),
			Adapter:                  adapter,
			CredentialStore:          string(store),
			EffectiveCredentialStore: string(a.EffectiveCredentialStore(runtime.GOOS, store)),
			AllowedModels:            allowedModels,
			Notes:                    rt.Notes,
		}
		entries = append(entries, entry)
		if entry.Enabled {
			for _, m := range rt.AllowedModels {
				for _, tier := range m.Tiers {
					tiers[tier] = append(tiers[tier], id+":"+m.ID)
				}
			}
		}
	}
	for tier := range tiers {
		sort.Strings(tiers[tier])
	}
	return entries, tiers
}

func formatGuideModel(m config.RuntimeModel) string {
	meta := make([]string, 0, 2)
	if len(m.Tiers) > 0 {
		meta = append(meta, strings.Join(m.Tiers, ","))
	}
	if len(m.Reasoning) > 0 {
		meta = append(meta, "reasoning:"+strings.Join(m.Reasoning, ","))
	}
	if len(meta) == 0 {
		return "`" + m.ID + "`"
	}
	return fmt.Sprintf("`%s` [%s]", m.ID, strings.Join(meta, "; "))
}

func formatGuideStore(configured, effective string) string {
	if configured == "" || configured == effective {
		return effective
	}
	return configured + " -> " + effective
}

func (c cli) cmdRuntimeGuide(cfg *config.Config, args []string) int {
	flags := c.newFlagSet("runtime guide")
	jsonOut := flags.Bool("json", false, "emit JSON")
	all := flags.Bool("all", false, "include registered harnesses")
	pos, err := parseInterspersed(flags, args)
	if err != nil || len(pos) > 0 {
		_, _ = fmt.Fprintln(c.stderr, "curator: runtime guide [--json] [--all]")
		return exitUsage
	}
	entries, tiers := c.runtimeGuide(cfg, *all)
	configured := len(cfg.Runtimes) > 0
	if *jsonOut {
		return c.printJSON(map[string]any{
			"schema":     "archon-runtime-guide/v1",
			"configured": configured,
			"host":       map[string]string{"os": runtime.GOOS, "arch": runtime.GOARCH},
			"harnesses":  entries,
			"tiers":      tiers,
			"setup":      "Use runtime set <harness> --enabled --model <spec> to configure local availability.",
		})
	}
	_, _ = fmt.Fprint(c.stdout, "# Archon Host Runtime Guide\n\n")
	_, _ = fmt.Fprintf(c.stdout, "Host: `%s/%s`\n\n", runtime.GOOS, runtime.GOARCH)
	if !configured {
		_, _ = fmt.Fprintln(c.stdout, "No harnesses are configured. Run `archon runtime set <harness> --enabled --model <spec>` to add local availability.")
		_, _ = fmt.Fprintln(c.stdout)
	} else if len(entries) == 0 && !*all {
		_, _ = fmt.Fprintln(c.stdout, "No harnesses are currently enabled. Run `archon runtime list` or `archon runtime guide --all` to inspect configured entries.")
		_, _ = fmt.Fprintln(c.stdout)
	}
	if len(entries) > 0 {
		_, _ = fmt.Fprintln(c.stdout, "| Harness | Enabled | Binary | Available | Credential store | Models |\n|---|---:|---|---:|---|---|")
		notesLines := []string{}
		for _, h := range entries {
			models := make([]string, 0, len(h.AllowedModels))
			for _, m := range h.AllowedModels {
				models = append(models, formatGuideModel(m))
				if m.Notes != "" {
					notesLines = append(notesLines, fmt.Sprintf("- **%s / `%s`:** %s", h.ID, m.ID, m.Notes))
				}
			}
			modelCell := "(none)"
			if len(models) > 0 {
				modelCell = strings.Join(models, ", ")
			}
			_, _ = fmt.Fprintf(c.stdout, "| %s | %t | `%s` | %t | %s | %s |\n", h.ID, h.Enabled, h.Binary, h.BinaryAvailable, formatGuideStore(h.CredentialStore, h.EffectiveCredentialStore), modelCell)
			if h.Notes != "" {
				notesLines = append(notesLines, fmt.Sprintf("- **%s:** %s", h.ID, h.Notes))
			}
		}
		if len(notesLines) > 0 {
			_, _ = fmt.Fprint(c.stdout, "\n## Notes\n\n")
			for _, line := range notesLines {
				_, _ = fmt.Fprintln(c.stdout, line)
			}
		}
	}
	_, _ = fmt.Fprint(c.stdout, "\n## Tier routing\n\n")
	for _, tier := range config.RuntimeModelTiers {
		val := "(none)"
		if len(tiers[tier]) > 0 {
			val = strings.Join(tiers[tier], ", ")
		}
		_, _ = fmt.Fprintf(c.stdout, "- **%s:** %s\n", tier, val)
	}
	_, _ = fmt.Fprintln(c.stdout, "\nManage entries with `archon runtime list`, `set`, `enable`, `disable`, and `unset`.")
	return exitOK
}

func (c cli) cmdRuntimeList(cfg *config.Config, args []string) int {
	flags := c.newFlagSet("runtime list")
	jsonOut := flags.Bool("json", false, "emit JSON")
	enabled := flags.Bool("enabled", false, "show enabled entries only")
	pos, err := parseInterspersed(flags, args)
	if err != nil || len(pos) > 0 {
		_, _ = fmt.Fprintln(c.stderr, "curator: runtime list [--json] [--enabled]")
		return exitUsage
	}
	entries, _ := c.runtimeGuide(cfg, true)
	filtered := entries[:0]
	for _, e := range entries {
		if e.Configured && (!*enabled || e.Enabled) {
			filtered = append(filtered, e)
		}
	}
	entries = filtered
	if *jsonOut {
		return c.printJSON(map[string]any{"schema": "archon-runtime-list/v1", "harnesses": entries})
	}
	_, _ = fmt.Fprintln(c.stdout, "HARNESS\tENABLED\tBINARY\tAVAILABLE\tMODELS")
	for _, e := range entries {
		models := []string{}
		for _, m := range e.AllowedModels {
			models = append(models, m.ID)
		}
		_, _ = fmt.Fprintf(c.stdout, "%s\t%t\t%s\t%t\t%s\n", e.ID, e.Enabled, e.Binary, e.BinaryAvailable, strings.Join(models, ","))
	}
	return exitOK
}

type modelSpecFlags []config.RuntimeModel

func (m *modelSpecFlags) String() string { return "" }
func (m *modelSpecFlags) Set(v string) error {
	model, err := config.ParseRuntimeModelSpec(v)
	if err == nil {
		*m = append(*m, model)
	}
	return err
}

func runtimeCanonical(id string) (string, bool) {
	id = envregistry.NormalizeEnvID(id)
	_, err := envregistry.ByID(id)
	return id, err == nil
}
func runtimeEntryMap(rt config.RuntimeHarness) map[string]any {
	b, _ := json.Marshal(rt)
	out := map[string]any{}
	_ = json.Unmarshal(b, &out)
	return out
}
func (c cli) writeRuntime(cfg *config.Config, id string, rt config.RuntimeHarness, unset bool) int {
	obj, err := config.ReadRaw(cfg.Path)
	if err != nil {
		_, _ = fmt.Fprintln(c.stderr, "curator:", err)
		return exitFail
	}
	schema, _ := obj["schema_version"].(float64)
	if schema != float64(config.SchemaVersion7) && schema != float64(config.StartupVerificationSchemaVersion) && schema != float64(config.SchemaVersion5) {
		config.PromoteSchemaPreservingPosture(obj, config.SchemaVersion5, cfg.EffectiveSecurityPosture())
	}
	runtimes, _ := obj["runtimes"].(map[string]any)
	if runtimes == nil {
		runtimes = map[string]any{}
		obj["runtimes"] = runtimes
	}
	if unset {
		delete(runtimes, id)
		if len(runtimes) == 0 {
			delete(obj, "runtimes")
		}
	} else {
		runtimes[id] = runtimeEntryMap(rt)
		if rt.CredentialStore != "" {
			env, _ := obj["environments"].(map[string]any)
			if env == nil {
				env = map[string]any{}
				obj["environments"] = env
			}
			stores, _ := env["credential_store"].(map[string]any)
			if stores == nil {
				stores = map[string]any{}
				env["credential_store"] = stores
			}
			defaults, _ := stores[envregistry.CredentialStoreDefaultProfile].(map[string]any)
			if defaults == nil {
				defaults = map[string]any{}
				stores[envregistry.CredentialStoreDefaultProfile] = defaults
			}
			defaults[id] = string(rt.CredentialStore)
		}
	}
	updated, err := config.WriteRaw(cfg.Path, obj)
	if err != nil {
		_, _ = fmt.Fprintln(c.stderr, "curator:", err)
		return exitFail
	}
	if unset {
		_, _ = fmt.Fprintf(c.stdout, "unset runtimes.%s\n", id)
		return exitOK
	}
	return c.printJSON(updated.Runtimes[id])
}

func (c cli) cmdRuntimeSet(cfg *config.Config, args []string) int {
	flags := c.newFlagSet("runtime set")
	enable := flags.Bool("enabled", false, "enable")
	disable := flags.Bool("disabled", false, "disable")
	binary := flags.String("binary", "", "binary name")
	adapter := flags.String("adapter", "", "adapter name")
	store := flags.String("credential-store", "", "credential store")
	var models modelSpecFlags
	flags.Var(&models, "model", "allowed model specification")
	modelsJSON := flags.String("models-json", "", "models JSON array")
	clearModels := flags.Bool("clear-models", false, "clear models")
	notes := flags.String("notes", "", "notes")
	clearNotes := flags.Bool("clear-notes", false, "clear notes")
	rawJSON := flags.String("json", "", "replace entry JSON")
	pos, err := parseInterspersed(flags, args)
	if err != nil || len(pos) != 1 || (*enable && *disable) {
		_, _ = fmt.Fprintln(c.stderr, "curator: runtime set <harness> [flags]")
		return exitUsage
	}
	id, ok := runtimeCanonical(pos[0])
	if !ok {
		_, _ = fmt.Fprintf(c.stderr, "curator: unknown harness %q\n", pos[0])
		return exitUsage
	}
	rt := cfg.Runtimes[id]
	fieldFlags := *enable || *disable || *binary != "" || *adapter != "" || *store != "" || len(models) > 0 || *modelsJSON != "" || *clearModels || *notes != "" || *clearNotes
	if *rawJSON == "" && !fieldFlags {
		_, _ = fmt.Fprintln(c.stderr, "curator: runtime set requires at least one field flag or --json")
		return exitUsage
	}
	if *rawJSON != "" {
		if fieldFlags {
			_, _ = fmt.Fprintln(c.stderr, "curator: --json cannot be combined with field flags")
			return exitUsage
		}
		var raw map[string]any
		if err := json.Unmarshal([]byte(*rawJSON), &raw); err != nil {
			_, _ = fmt.Fprintf(c.stderr, "curator: invalid --json object: %v\n", err)
			return exitUsage
		}
		parsed, err := config.Parse(map[string]any{"schema_version": config.SchemaVersion5, "skills_root": ".", "projects": map[string]any{}, "runtimes": map[string]any{id: raw}}, cfg.Path)
		if err != nil {
			_, _ = fmt.Fprintln(c.stderr, "curator:", err)
			return exitUsage
		}
		rt = parsed.Runtimes[id]
	} else {
		if *enable {
			rt.Enabled = true
		}
		if *disable {
			rt.Enabled = false
		}
		if *binary != "" {
			rt.Binary = *binary
		}
		if *adapter != "" {
			rt.Adapter = *adapter
		}
		if *store != "" {
			rt.CredentialStore = envregistry.CredentialStoreSelection(*store)
			if !rt.CredentialStore.Valid() {
				_, _ = fmt.Fprintln(c.stderr, "curator: invalid credential store; expected native, file, or keychain")
				return exitUsage
			}
		}
		if (*clearModels && (len(models) > 0 || *modelsJSON != "")) || (*modelsJSON != "" && len(models) > 0) {
			_, _ = fmt.Fprintln(c.stderr, "curator: --model, --models-json, and --clear-models are mutually exclusive")
			return exitUsage
		}
		if *clearModels {
			rt.AllowedModels = nil
		} else if len(models) > 0 {
			seen := make(map[string]bool, len(models))
			for _, m := range models {
				if seen[m.ID] {
					_, _ = fmt.Fprintf(c.stderr, "curator: duplicate model id %q\n", m.ID)
					return exitUsage
				}
				seen[m.ID] = true
			}
			rt.AllowedModels = models
		} else if *modelsJSON != "" {
			var rawModels any
			if err := json.Unmarshal([]byte(*modelsJSON), &rawModels); err != nil {
				_, _ = fmt.Fprintf(c.stderr, "curator: invalid --models-json value: %v\n", err)
				return exitUsage
			}
			entry := runtimeEntryMap(rt)
			entry["allowed_models"] = rawModels
			parsed, parseErr := config.Parse(map[string]any{"schema_version": config.SchemaVersion5, "skills_root": ".", "projects": map[string]any{}, "runtimes": map[string]any{id: entry}}, cfg.Path)
			if parseErr != nil {
				_, _ = fmt.Fprintln(c.stderr, "curator:", parseErr)
				return exitUsage
			}
			rt = parsed.Runtimes[id]
		}
		if *clearNotes && *notes != "" {
			_, _ = fmt.Fprintln(c.stderr, "curator: --notes and --clear-notes cannot be combined")
			return exitUsage
		}
		if *clearNotes {
			rt.Notes = ""
		} else if *notes != "" {
			rt.Notes = *notes
		}
	}
	if code := c.writeRuntime(cfg, id, rt, false); code != exitOK {
		return code
	}
	return exitOK
}

func (c cli) cmdRuntimeToggle(cfg *config.Config, args []string, enabled bool) int {
	if len(args) != 1 || strings.HasPrefix(args[0], "-") {
		_, _ = fmt.Fprintln(c.stderr, "curator: runtime enable|disable <harness>")
		return exitUsage
	}
	id, ok := runtimeCanonical(args[0])
	if !ok {
		_, _ = fmt.Fprintf(c.stderr, "curator: unknown harness %q\n", args[0])
		return exitUsage
	}
	rt := cfg.Runtimes[id]
	rt.Enabled = enabled
	return c.writeRuntime(cfg, id, rt, false)
}

func (c cli) cmdRuntimeUnset(cfg *config.Config, args []string) int {
	if len(args) != 1 || strings.HasPrefix(args[0], "-") {
		_, _ = fmt.Fprintln(c.stderr, "curator: runtime unset <harness>")
		return exitUsage
	}
	id, ok := runtimeCanonical(args[0])
	if !ok {
		_, _ = fmt.Fprintf(c.stderr, "curator: unknown harness %q\n", args[0])
		return exitUsage
	}
	if _, present := cfg.Runtimes[id]; !present {
		_, _ = fmt.Fprintf(c.stderr, "curator: runtime %q is not configured\n", id)
		return exitFail
	}
	return c.writeRuntime(cfg, id, config.RuntimeHarness{}, true)
}

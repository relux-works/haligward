package envregistry

import "testing"

// CredentialStoreFor prefers an explicit profile choice, then the machine
// default, while rejecting malformed selectors at either layer.
func TestCredentialStoreForPrecedence(t *testing.T) {
	cases := []struct {
		name    string
		config  MachineConfig
		profile string
		want    CredentialStoreSelection
		wantErr bool
	}{
		{name: "profile over default", config: MachineConfig{CredentialStore: map[string]map[string]CredentialStoreSelection{"*": {CodexCLI: CredentialStoreFile}, "team": {CodexCLI: CredentialStoreKeychain}}}, profile: "team", want: CredentialStoreKeychain},
		{name: "explicit native over default", config: MachineConfig{CredentialStore: map[string]map[string]CredentialStoreSelection{"*": {CodexCLI: CredentialStoreFile}, "team": {CodexCLI: CredentialStoreNative}}}, profile: "team", want: CredentialStoreNative},
		{name: "default", config: MachineConfig{CredentialStore: map[string]map[string]CredentialStoreSelection{"*": {CodexCLI: CredentialStoreFile}}}, profile: "team", want: CredentialStoreFile},
		{name: "default layer lookup", config: MachineConfig{CredentialStore: map[string]map[string]CredentialStoreSelection{"*": {CodexCLI: CredentialStoreKeychain}}}, profile: "*", want: CredentialStoreKeychain},
		{name: "native fallback", profile: "team", want: CredentialStoreNative},
		{name: "invalid profile selector", config: MachineConfig{CredentialStore: map[string]map[string]CredentialStoreSelection{"team": {CodexCLI: "auto"}}}, profile: "team", wantErr: true},
		{name: "invalid default selector", config: MachineConfig{CredentialStore: map[string]map[string]CredentialStoreSelection{"*": {CodexCLI: "auto"}}}, profile: "team", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.config.CredentialStoreFor(tc.profile, CodexCLI)
			if (err != nil) != tc.wantErr || got != tc.want {
				t.Fatalf("CredentialStoreFor = (%q, %v), want (%q, err=%t)", got, err, tc.want, tc.wantErr)
			}
		})
	}
}

// EffectiveCredentialStore applies only declared platform and forced defaults;
// explicit file and keychain selections remain stable across platforms.
func TestEffectiveCredentialStore(t *testing.T) {
	antigravity, err := ByID(Antigravity)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name      string
		adapter   Adapter
		goos      string
		selection CredentialStoreSelection
		want      CredentialStoreSelection
	}{
		{name: "Antigravity darwin native", adapter: antigravity, goos: "darwin", selection: CredentialStoreNative, want: CredentialStoreKeychain},
		{name: "Antigravity linux native", adapter: antigravity, goos: "linux", selection: CredentialStoreNative, want: CredentialStoreFile},
		{name: "Antigravity explicit file", adapter: antigravity, goos: "darwin", selection: CredentialStoreFile, want: CredentialStoreFile},
		{name: "Antigravity explicit keychain", adapter: antigravity, goos: "linux", selection: CredentialStoreKeychain, want: CredentialStoreKeychain},
		{name: "legacy native", adapter: Adapter{}, goos: "darwin", selection: CredentialStoreNative, want: CredentialStoreNative},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.adapter.EffectiveCredentialStore(tc.goos, tc.selection); got != tc.want {
				t.Fatalf("EffectiveCredentialStore = %q, want %q", got, tc.want)
			}
		})
	}
}

// Keyring preference is derived solely from the adapter's platform passthrough traits.
func TestHasKeyringPreferredPassthrough(t *testing.T) {
	codex, err := ByID(CodexCLI)
	if err != nil {
		t.Fatal(err)
	}
	claude, err := ByID(ClaudeCode)
	if err != nil {
		t.Fatal(err)
	}
	if !codex.HasKeyringPreferredPassthrough("linux") || claude.HasKeyringPreferredPassthrough("linux") {
		t.Fatal("keyring preferred passthrough trait did not follow the selected platform entries")
	}
}

// Registry capability traits distinguish the guarded legacy adapter from the
// native-store adapters and managed-home specifications.
func TestCredentialStoreCapabilityTraits(t *testing.T) {
	for _, tc := range []struct {
		id       string
		keychain bool
		file     bool
	}{
		{id: Muse, file: true},
		{id: ClaudeCode, keychain: true, file: true},
		{id: CodexCLI, keychain: true, file: true},
		{id: OpenCode, keychain: true, file: true},
		{id: Pi, keychain: true, file: true},
		{id: Antigravity, keychain: true, file: true},
		{id: "kimi_code", keychain: true, file: true},
	} {
		adapter, err := ByID(tc.id)
		if err != nil {
			t.Fatal(err)
		}
		if adapter.SupportsKeychainStore != tc.keychain || adapter.SupportsFileStore != tc.file {
			t.Fatalf("%s capabilities = keychain:%t file:%t", tc.id, adapter.SupportsKeychainStore, adapter.SupportsFileStore)
		}
	}
}

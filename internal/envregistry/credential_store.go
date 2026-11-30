package envregistry

import "fmt"

// CredentialStoreSelection is the machine-owned selector, not a native backend
// or a runtime capability claim. Native is the default, including for old configs.
type CredentialStoreSelection string

// Machine selector values and activation diagnostics (login-readiness section 2).
const (
	CredentialStoreDefaultProfile                           = "*"
	CredentialStoreNative          CredentialStoreSelection = "native"
	CredentialStoreFile            CredentialStoreSelection = "file"
	CredentialStoreKeychain        CredentialStoreSelection = "keychain"
	DiagCredentialStoreUnsupported                          = "environment_credential_store_unsupported"
	DiagCodexSettingsUnsupported                            = "codex_settings_unsupported"
)

// Valid reports the closed login-readiness section 2 selector vocabulary.
func (s CredentialStoreSelection) Valid() bool {
	return s == CredentialStoreNative || s == CredentialStoreFile || s == CredentialStoreKeychain
}

// CredentialStoreFor reads only the machine selector. It never probes vendor
// state, normalizes profile names, or interprets package content as policy.
func (c MachineConfig) CredentialStoreFor(profile, id string) (CredentialStoreSelection, error) {
	if _, err := ByID(id); err != nil {
		return "", err
	}
	if selection, present := c.CredentialStore[profile][id]; present {
		if !selection.Valid() {
			return "", fmt.Errorf("%s: invalid machine credential_store selector for %s/%s", DiagCredentialStoreUnsupported, profile, id)
		}
		return selection, nil
	}
	if profile != CredentialStoreDefaultProfile {
		if selection, present := c.CredentialStore[CredentialStoreDefaultProfile][id]; present {
			if !selection.Valid() {
				return "", fmt.Errorf("%s: invalid machine credential_store selector for %s/%s", DiagCredentialStoreUnsupported, CredentialStoreDefaultProfile, id)
			}
			return selection, nil
		}
	}
	return CredentialStoreNative, nil
}

// EffectiveCredentialStore resolves native through platform defaults and any
// adapter-forced mapping while preserving explicit file and keychain choices.
func (a Adapter) EffectiveCredentialStore(goos string, selection CredentialStoreSelection) CredentialStoreSelection {
	switch selection {
	case CredentialStoreKeychain:
		return CredentialStoreKeychain
	case CredentialStoreFile:
		return CredentialStoreFile
	case CredentialStoreNative, "":
		if goos == "darwin" && a.NativeDefaultStoreDarwin != "" {
			return a.NativeDefaultStoreDarwin
		}
		if a.ForcedCredentialStore != "" {
			return a.ForcedCredentialStore
		}
		return CredentialStoreNative
	default:
		return selection
	}
}

// HasKeyringPreferredPassthrough reports whether this platform uses an
// operator-global keyring passthrough that cannot be isolated per home.
func (a Adapter) HasKeyringPreferredPassthrough(goos string) bool {
	for _, entry := range a.PassthroughFor(goos) {
		if entry.Strategy == StrategyKeyringPreferred {
			return true
		}
	}
	return false
}

// initializeCredentialStoreTraits derives legacy registry store capabilities
// from structural adapter traits; managed-home adapters declare theirs in
// adapterFromManagedSpec. Multi-XDG file-only adapters keep keychain disabled.
func initializeCredentialStoreTraits() {
	for i := range Registry {
		Registry[i].SupportsFileStore = true
		if len(Registry[i].HomeVariables) == 0 {
			Registry[i].SupportsKeychainStore = true
		}
	}
}

package seatprobe

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/relux-works/haligward/internal/harnessregistry"
)

const (
	SeatConfigSchemaVersion = "seat-config/v1"
	SeatMarkerSchemaVersion = "seat-marker/v1"
	SeatMarkerFilename      = ".haligward-seat.json"
	DefaultSeatsRoot        = "/opt/haligward/seats"
	DefaultRunDir           = "/opt/haligward/run"
	DefaultUserPrefix       = "hw-"
	MinSeatUID              = 500
)

// ErrSeatUserNotFound reports that the target seat OS account does not exist yet.
var ErrSeatUserNotFound = errors.New("seat_user_not_found")

func seatUserNotFoundError(seatUser, configHint string) error {
	hint := fmt.Sprintf("sudo haligward-seat create --user %s --apply", seatUser)
	if strings.TrimSpace(configHint) != "" {
		hint = fmt.Sprintf("sudo haligward-seat create --config %s --apply", strings.TrimSpace(configHint))
	}
	return fmt.Errorf("%w: seat user %q does not exist; run: %s", ErrSeatUserNotFound, seatUser, hint)
}

var (
	// Strict unprivileged seat username: 2-32 lowercase chars starting with [a-z].
	validSeatUserRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,31}$`)

	reservedSeatUsers = map[string]bool{
		"root":    true,
		"daemon":  true,
		"nobody":  true,
		"wheel":   true,
		"admin":   true,
		"staff":   true,
		"www":     true,
		"guest":   true,
		"shared":  true,
		"sys":     true,
		"bin":     true,
		"operator": true,
	}

	unsafeHomePaths = map[string]bool{
		"/":                    true,
		"/Users":               true,
		"/Users/Shared":        true,
		"/System":              true,
		"/Library":             true,
		"/Applications":        true,
		"/opt":                 true,
		"/opt/haligward":       true,
		"/opt/haligward/seats": true,
		"/opt/haligward/bin":   true,
		"/opt/haligward/run":   true,
		"/etc":                 true,
		"/var":                 true,
		"/tmp":                 true,
		"/private":             true,
		"/private/tmp":         true,
		"/private/var":         true,
		"/private/etc":         true,
		"/usr":                 true,
		"/bin":                 true,
		"/sbin":                true,
	}
)

// Access levels for git-host SeatPlugins.
const (
	PluginAccessReadOnly  = "read_only"
	PluginAccessReadWrite = "read_write"
)

var (
	validHostRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}[a-zA-Z0-9]$`)
	validRepoRe = regexp.MustCompile(`^[a-zA-Z0-9._-]+(/[a-zA-Z0-9._-]+)+$`)
)

// GitHostPluginConfig configures a scoped Deploy Key git-host plugin (github or gitlab).
type GitHostPluginConfig struct {
	Host     string   `json:"host,omitempty"`
	Repos    []string `json:"repos"`
	Access   string   `json:"access,omitempty"`
	CloneDir string   `json:"clone_dir,omitempty"`
	Clone    bool     `json:"clone,omitempty"`
}

// SeatPluginsConfig declares optional pluggable seat integrations.
type SeatPluginsConfig struct {
	GitHub *GitHostPluginConfig `json:"github,omitempty"`
	GitLab *GitHostPluginConfig `json:"gitlab,omitempty"`
}

// SeatZeroSecretConfig declares zero-secret proxy and host-side sign.sock
// settings stored in seat.json (contains ONLY non-secret endpoints/pubkeys).
type SeatZeroSecretConfig struct {
	ProxyURL      string `json:"proxy_url,omitempty"`
	CABundlePath  string `json:"ca_bundle_path,omitempty"`
	SignSocket    string `json:"sign_socket,omitempty"`
	SigningPubKey string `json:"signing_pub_key,omitempty"`
	GitUserName   string `json:"git_user_name,omitempty"`
	GitUserEmail  string `json:"git_user_email,omitempty"`
}

// SeatConfig is the declarative seat definition stored in seat.json.
type SeatConfig struct {
	Version    string                `json:"version"`
	Seat       string                `json:"seat,omitempty"`
	User       string                `json:"user"`
	FullName   string                `json:"full_name,omitempty"`
	Home       string                `json:"home"`
	Group      string                `json:"group,omitempty"`
	Hidden     bool                  `json:"hidden"`
	Harnesses  []string              `json:"harnesses,omitempty"`
	Plugins    *SeatPluginsConfig    `json:"plugins,omitempty"`
	ZeroSecret *SeatZeroSecretConfig `json:"zero_secret,omitempty"`
}

// SeatMarker is written into <home>/.haligward-seat.json by provision --apply
// and verified before destroy --apply is ever allowed to delete a seat user.
type SeatMarker struct {
	Version   string `json:"version"`
	User      string `json:"user"`
	Home      string `json:"home"`
	Group     string `json:"group,omitempty"`
	CreatedAt string `json:"created_at"`
	CreatedBy string `json:"created_by,omitempty"`
}

// UserAccount holds resolved OS account metadata (injectable for tests).
type UserAccount struct {
	Exists   bool
	Username string
	UID      int
	GID      int
	HomeDir  string
}

// SafetyContext supplies operator/OS identity inputs for strict safety guards.
type SafetyContext struct {
	CurrentUser  string
	SudoUser     string
	OperatorHome string
	LookupUser   func(name string) UserAccount
}

func defaultSafetyContext() SafetyContext {
	var curUser, opHome string
	if u, err := user.Current(); err == nil {
		curUser = u.Username
		opHome = u.HomeDir
	}
	sudoUser := strings.TrimSpace(os.Getenv("SUDO_USER"))
	if sudoUser != "" {
		if su, err := user.Lookup(sudoUser); err == nil && su.HomeDir != "" {
			opHome = su.HomeDir
		}
	}
	return SafetyContext{
		CurrentUser:  curUser,
		SudoUser:     sudoUser,
		OperatorHome: opHome,
		LookupUser:   defaultLookupUser,
	}
}

func defaultLookupUser(name string) UserAccount {
	u, err := user.Lookup(name)
	if err != nil {
		return UserAccount{Exists: false, Username: name}
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	return UserAccount{
		Exists:   true,
		Username: u.Username,
		UID:      uid,
		GID:      gid,
		HomeDir:  u.HomeDir,
	}
}

// DefaultHarnessNames returns the registered Step-0 probe harness short names.
func DefaultHarnessNames() []string {
	targets := harnessregistry.DefaultSeatProbeTargets()
	out := make([]string, 0, len(targets))
	for _, t := range targets {
		out = append(out, t.Name)
	}
	return out
}

// NormalizeSeatIdentity resolves logical seat name, OS username (defaulting to
// hw-<seat> when --seat is given), and dedicated agent home directory
// (defaulting to <seatsRoot>/<seat>, i.e. /opt/haligward/seats/<seat>, while
// preserving explicit legacy --home paths such as /Users/<user>).
func NormalizeSeatIdentity(seatName, userName, home, seatsRoot string) (string, string, string) {
	seat := strings.TrimSpace(seatName)
	user := strings.TrimSpace(userName)
	h := strings.TrimSpace(home)
	root := strings.TrimSpace(seatsRoot)
	if root == "" {
		root = DefaultSeatsRoot
	}
	root = filepath.Clean(root)

	if seat != "" {
		if user == "" {
			if strings.HasPrefix(seat, DefaultUserPrefix) {
				user = seat
				seat = strings.TrimPrefix(seat, DefaultUserPrefix)
			} else {
				user = DefaultUserPrefix + seat
			}
		}
		if h == "" && seat != "" {
			h = filepath.Join(root, seat)
		}
	} else if user != "" {
		derived := strings.TrimPrefix(user, DefaultUserPrefix)
		if derived == "" {
			derived = user
		}
		seat = derived
		if h == "" {
			h = filepath.Join(root, derived)
		}
	}
	if h != "" {
		h = filepath.Clean(h)
	}
	return seat, user, h
}

// NewStarterSeatConfig builds a validated starter SeatConfig for `init`.
func NewStarterSeatConfig(seatUser, home, group, fullName string, hidden bool, harnesses []string) (SeatConfig, error) {
	return NewStarterSeatConfigWithSeat("", seatUser, home, "", group, fullName, hidden, harnesses)
}

// NewStarterSeatConfigWithSeat builds a validated starter SeatConfig from a
// logical --seat name (defaulting OS user to hw-<seat> and home to
// <seatsRoot>/<seat>) and/or explicit --user/--home overrides.
func NewStarterSeatConfigWithSeat(seatName, seatUser, home, seatsRoot, group, fullName string, hidden bool, harnesses []string) (SeatConfig, error) {
	normSeat, normUser, normHome := NormalizeSeatIdentity(seatName, seatUser, home, seatsRoot)
	cfg := SeatConfig{
		Version:   SeatConfigSchemaVersion,
		Seat:      normSeat,
		User:      normUser,
		FullName:  strings.TrimSpace(fullName),
		Home:      normHome,
		Group:     strings.TrimSpace(group),
		Hidden:    hidden,
		Harnesses: harnesses,
	}
	cfg = cfg.WithDefaults()
	if err := cfg.Validate(defaultSafetyContext()); err != nil {
		return SeatConfig{}, err
	}
	return cfg, nil
}

// WithDefaults fills omitted optional fields deterministically.
func (c SeatConfig) WithDefaults() SeatConfig {
	c.Seat, c.User, c.Home = NormalizeSeatIdentity(c.Seat, c.User, c.Home, "")
	if c.Version == "" {
		c.Version = SeatConfigSchemaVersion
	}
	if c.User != "" {
		if strings.TrimSpace(c.FullName) == "" {
			c.FullName = "Haligward Seat " + c.User
		}
	}
	if strings.TrimSpace(c.Group) == "" {
		c.Group = DefaultIPCGroup
	}
	if c.Home != "" {
		c.Home = filepath.Clean(strings.TrimSpace(c.Home))
	}
	if len(c.Harnesses) == 0 {
		c.Harnesses = DefaultHarnessNames()
	}
	if c.Plugins != nil {
		if c.Plugins.GitHub != nil {
			gh := *c.Plugins.GitHub
			if strings.TrimSpace(gh.Host) == "" {
				gh.Host = "github.com"
			}
			if strings.TrimSpace(gh.Access) == "" {
				gh.Access = PluginAccessReadOnly
			}
			if strings.TrimSpace(gh.CloneDir) == "" {
				gh.CloneDir = "src/github"
			}
			c.Plugins.GitHub = &gh
		}
		if c.Plugins.GitLab != nil {
			gl := *c.Plugins.GitLab
			if strings.TrimSpace(gl.Access) == "" {
				gl.Access = PluginAccessReadOnly
			}
			if strings.TrimSpace(gl.CloneDir) == "" {
				gl.CloneDir = "src/gitlab"
			}
			c.Plugins.GitLab = &gl
		}
	}
	return c
}

// ValidateSafety enforces all hard seat-user safety guards:
// - strict regex ^[a-z][a-z0-9_-]{1,31}$
// - hard-refuses reserved/system accounts (root, daemon, nobody, etc.)
// - hard-refuses current operator and SUDO_USER
// - hard-refuses any existing account with UID < 500
// - hard-refuses unsafe or operator home paths
func ValidateSafety(seatUser, seatHome string, sctx SafetyContext) (UserAccount, error) {
	if err := ValidateUserName(seatUser); err != nil {
		return UserAccount{}, err
	}
	target := strings.TrimSpace(seatUser)
	if sctx.CurrentUser != "" && strings.EqualFold(target, strings.TrimSpace(sctx.CurrentUser)) {
		return UserAccount{}, fmt.Errorf("seatprobe: refusing to operate on current operator user %q", target)
	}
	if sctx.SudoUser != "" && strings.EqualFold(target, strings.TrimSpace(sctx.SudoUser)) {
		return UserAccount{}, fmt.Errorf("seatprobe: refusing to operate on SUDO_USER %q", target)
	}
	lookup := sctx.LookupUser
	if lookup == nil {
		lookup = defaultLookupUser
	}
	acct := lookup(target)
	if acct.Exists && acct.UID < MinSeatUID {
		return acct, fmt.Errorf("seatprobe: refusing system account %q with uid %d (< %d)", target, acct.UID, MinSeatUID)
	}
	if seatHome != "" {
		if err := ValidateSeatHome(seatHome, sctx.OperatorHome); err != nil {
			return acct, err
		}
	}
	return acct, nil
}

// ValidateSeatHome ensures home is an absolute, shell-safe, non-system path
// distinct from the operator's home directory.
func ValidateSeatHome(home, operatorHome string) error {
	trimmed := strings.TrimSpace(home)
	if trimmed == "" || !filepath.IsAbs(trimmed) || strings.ContainsAny(trimmed, " \t\r\n'\"`$;&|") {
		return fmt.Errorf("seatprobe: invalid absolute home path %q", home)
	}
	clean := filepath.Clean(trimmed)
	if unsafeHomePaths[clean] {
		return fmt.Errorf("seatprobe: refusing unsafe home path %q", clean)
	}
	if op := strings.TrimSpace(operatorHome); op != "" {
		cleanOp := filepath.Clean(op)
		if clean == cleanOp {
			return fmt.Errorf("seatprobe: refusing operator home directory %q", clean)
		}
	}
	return nil
}

// Validate checks schema version, user/home/group safety guards, and harnesses.
func (c SeatConfig) Validate(sctx SafetyContext) error {
	if c.Version != SeatConfigSchemaVersion {
		return fmt.Errorf("seatprobe: unsupported seat config version %q (want %q)", c.Version, SeatConfigSchemaVersion)
	}
	if _, err := ValidateSafety(c.User, c.Home, sctx); err != nil {
		return err
	}
	if err := ValidateGroupName(c.Group); err != nil {
		return err
	}
	if len(c.Harnesses) > 0 {
		if _, err := resolveTargets(c.Harnesses); err != nil {
			return err
		}
	}
	if c.Plugins != nil {
		if c.Plugins.GitHub != nil {
			if err := validateGitHostPlugin("github", *c.Plugins.GitHub); err != nil {
				return err
			}
		}
		if c.Plugins.GitLab != nil {
			if err := validateGitHostPlugin("gitlab", *c.Plugins.GitLab); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateGitHostPlugin(name string, cfg GitHostPluginConfig) error {
	host := strings.TrimSpace(cfg.Host)
	if host == "" || !validHostRe.MatchString(host) || strings.Contains(host, "..") {
		return fmt.Errorf("seatprobe: plugins.%s.host %q is invalid", name, cfg.Host)
	}
	access := strings.TrimSpace(cfg.Access)
	if access != "" && access != PluginAccessReadOnly && access != PluginAccessReadWrite {
		return fmt.Errorf("seatprobe: plugins.%s.access %q must be %q or %q", name, cfg.Access, PluginAccessReadOnly, PluginAccessReadWrite)
	}
	if len(cfg.Repos) == 0 {
		return fmt.Errorf("seatprobe: plugins.%s.repos must declare at least one repo", name)
	}
	for _, r := range cfg.Repos {
		trimmed := strings.TrimSpace(r)
		if !validRepoRe.MatchString(trimmed) || strings.Contains(trimmed, "..") {
			return fmt.Errorf("seatprobe: plugins.%s invalid repo %q", name, r)
		}
	}
	if cd := strings.TrimSpace(cfg.CloneDir); cd != "" {
		clean := filepath.Clean(cd)
		if filepath.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) || strings.ContainsAny(cd, " \t\r\n'\"`$;&|") {
			return fmt.Errorf("seatprobe: plugins.%s.clone_dir %q must be a safe relative path", name, cfg.CloneDir)
		}
	}
	return nil
}

// LoadSeatConfig strictly decodes a seat.json file (rejecting unknown fields).
func LoadSeatConfig(path string) (SeatConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return SeatConfig{}, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var cfg SeatConfig
	if err := dec.Decode(&cfg); err != nil {
		return SeatConfig{}, fmt.Errorf("seatprobe: decoding %s: %w", path, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return SeatConfig{}, fmt.Errorf("seatprobe: trailing data in %s", path)
	}
	return cfg.WithDefaults(), nil
}

// SaveSeatConfig writes cfg as formatted JSON (refusing overwrite unless force).
func SaveSeatConfig(path string, cfg SeatConfig, force bool) error {
	if !force {
		if _, err := os.Stat(path); err == nil {
			return fmt.Errorf("seatprobe: %s already exists (pass --force to overwrite)", path)
		}
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(path, raw, 0o644)
}

// MarkerPath returns <home>/.haligward-seat.json.
func MarkerPath(home string) string {
	return filepath.Join(filepath.Clean(home), SeatMarkerFilename)
}

// VerifySeatMarker strictly verifies that <home>/.haligward-seat.json exists,
// is a regular non-symlink file, parses as seat-marker/v1, and matches user+home.
func VerifySeatMarker(seatUser, seatHome string) (SeatMarker, error) {
	p := MarkerPath(seatHome)
	info, err := os.Lstat(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return SeatMarker{}, fmt.Errorf("seat_marker_missing: %s not found (refusing to delete non-seat user/home)", p)
		}
		return SeatMarker{}, fmt.Errorf("seat_marker_unreadable: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return SeatMarker{}, fmt.Errorf("seat_marker_invalid: %s must be a regular file (not symlink/dir)", p)
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return SeatMarker{}, fmt.Errorf("seat_marker_unreadable: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var m SeatMarker
	if err := dec.Decode(&m); err != nil {
		return SeatMarker{}, fmt.Errorf("seat_marker_invalid: %w", err)
	}
	if m.Version != SeatMarkerSchemaVersion {
		return SeatMarker{}, fmt.Errorf("seat_marker_invalid: unsupported version %q", m.Version)
	}
	if strings.TrimSpace(m.User) != strings.TrimSpace(seatUser) {
		return SeatMarker{}, fmt.Errorf("seat_marker_mismatch: marker user %q != target user %q", m.User, seatUser)
	}
	if filepath.Clean(m.Home) != filepath.Clean(seatHome) {
		return SeatMarker{}, fmt.Errorf("seat_marker_mismatch: marker home %q != target home %q", m.Home, seatHome)
	}
	return m, nil
}

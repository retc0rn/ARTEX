package db

import (
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"
)

// ExecProfile is one named execution target agents can be routed to (WS3 §4.2):
// an SSH host the panel executes on directly, or the reserved "local" kind for
// the configured artex-runner. SSHKey/SSHPassword are secret columns (AES-256-GCM
// at rest via db/secrets.go); list/get never return them, only the Has* flags.
type ExecProfile struct {
	ID            int64     `json:"id"`
	Name          string    `json:"name"`
	Kind          string    `json:"kind"` // "ssh" | "local"
	Host          string    `json:"host"`
	Port          int       `json:"port"`
	Username      string    `json:"username"`
	AuthKind      string    `json:"auth_kind"` // "key" | "password"
	HasKey        bool      `json:"has_key"`
	HasPassword   bool      `json:"has_password"`
	HostKey       string    `json:"host_key"` // pinned host public key (TOFU, then strict)
	RemoteRoot    string    `json:"remote_root"`
	UpstreamProxy string    `json:"upstream_proxy"`
	Concurrency   int       `json:"concurrency"`
	Enabled       bool      `json:"enabled"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`

	// Write-only inputs, never scanned back out of the table.
	SSHKey      string `json:"-"`
	SSHPassword string `json:"-"`
}

const (
	ExecProfileSSH   = "ssh"
	ExecProfileLocal = "local"

	ExecAuthKey      = "key"
	ExecAuthPassword = "password"
)

// DefaultRemoteRoot is used when a profile leaves remote_root empty: the
// connecting user's home keeps the workspace writable without sudo.
const DefaultRemoteRoot = "~/.artex/tasks"

var execProfileNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// ValidateExecProfile normalizes and checks a profile before insert/update.
// SSH secrets are validated for presence only on create (updates may omit them
// to keep the stored value).
func ValidateExecProfile(p *ExecProfile, creating bool) error {
	p.Name = strings.ToLower(strings.TrimSpace(p.Name))
	if !execProfileNameRE.MatchString(p.Name) {
		return fmt.Errorf("profile name %q must be lowercase letters/digits/dashes, starting with a letter or digit", p.Name)
	}
	if p.Kind == "" {
		p.Kind = ExecProfileSSH
	}
	if p.Kind != ExecProfileSSH && p.Kind != ExecProfileLocal {
		return fmt.Errorf("invalid profile kind %q", p.Kind)
	}
	if p.Kind == ExecProfileLocal {
		// The local pseudo-profile carries no connection settings.
		return nil
	}
	p.Host = strings.TrimSpace(p.Host)
	if p.Host == "" {
		return errors.New("host is required for an ssh profile")
	}
	if strings.ContainsAny(p.Host, " \t\r\n/@") {
		return fmt.Errorf("invalid host %q", p.Host)
	}
	if p.Port == 0 {
		p.Port = 22
	}
	if p.Port < 1 || p.Port > 65535 {
		return fmt.Errorf("invalid port %d", p.Port)
	}
	p.Username = strings.TrimSpace(p.Username)
	if p.Username == "" {
		return errors.New("username is required for an ssh profile")
	}
	if strings.ContainsAny(p.Username, " \t\r\n") {
		return fmt.Errorf("invalid username %q", p.Username)
	}
	if p.AuthKind == "" {
		p.AuthKind = ExecAuthKey
	}
	if p.AuthKind != ExecAuthKey && p.AuthKind != ExecAuthPassword {
		return fmt.Errorf("invalid auth_kind %q", p.AuthKind)
	}
	if creating {
		if p.AuthKind == ExecAuthKey && strings.TrimSpace(p.SSHKey) == "" {
			return errors.New("ssh_key is required for key auth")
		}
		if p.AuthKind == ExecAuthPassword && p.SSHPassword == "" {
			return errors.New("ssh_password is required for password auth")
		}
	}
	p.RemoteRoot = strings.TrimSpace(p.RemoteRoot)
	if p.RemoteRoot == "" {
		p.RemoteRoot = DefaultRemoteRoot
	}
	if !strings.HasPrefix(p.RemoteRoot, "~/") && !path.IsAbs(p.RemoteRoot) {
		return fmt.Errorf("remote_root %q must be absolute or ~/-relative", p.RemoteRoot)
	}
	p.UpstreamProxy = strings.TrimSpace(p.UpstreamProxy)
	if p.UpstreamProxy != "" {
		u, err := url.Parse(p.UpstreamProxy)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "socks5" && u.Scheme != "socks5h") || u.Host == "" {
			return fmt.Errorf("upstream_proxy %q must be an http(s):// or socks5(h):// URL", p.UpstreamProxy)
		}
	}
	if p.Concurrency == 0 {
		p.Concurrency = 4
	}
	if p.Concurrency < 1 || p.Concurrency > 64 {
		return fmt.Errorf("invalid concurrency %d (want 1-64)", p.Concurrency)
	}
	return nil
}

const execProfileCols = `id, name, kind, host, port, username, auth_kind, ssh_key, ssh_password, host_key, remote_root, upstream_proxy, concurrency, enabled, created_at, updated_at`

func scanExecProfile(row interface{ Scan(...any) error }) (ExecProfile, error) {
	var p ExecProfile
	var sshKey, sshPass string
	err := row.Scan(&p.ID, &p.Name, &p.Kind, &p.Host, &p.Port, &p.Username, &p.AuthKind,
		&sshKey, &sshPass, &p.HostKey, &p.RemoteRoot, &p.UpstreamProxy,
		&p.Concurrency, &p.Enabled, &p.CreatedAt, &p.UpdatedAt)
	if err != nil {
		return ExecProfile{}, err
	}
	// Secrets are write-only over the API: report presence, never the value. A
	// value that fails to open is a hard error — same rule as every other
	// secret column (db/secrets.go).
	if isEncrypted(sshKey) {
		if _, err := openSecret(colExecSSHKey, sshKey); err != nil {
			return ExecProfile{}, err
		}
	}
	if isEncrypted(sshPass) {
		if _, err := openSecret(colExecSSHPass, sshPass); err != nil {
			return ExecProfile{}, err
		}
	}
	p.HasKey = sshKey != ""
	p.HasPassword = sshPass != ""
	return p, nil
}

// CreateExecProfile inserts one profile and returns its id. Secrets are sealed
// before the INSERT; the plaintext never touches the database.
func (d *DB) CreateExecProfile(p ExecProfile) (int64, error) {
	if err := ValidateExecProfile(&p, true); err != nil {
		return 0, err
	}
	key, err := sealSecret(colExecSSHKey, p.SSHKey)
	if err != nil {
		return 0, fmt.Errorf("seal ssh key: %w", err)
	}
	pass, err := sealSecret(colExecSSHPass, p.SSHPassword)
	if err != nil {
		return 0, fmt.Errorf("seal ssh password: %w", err)
	}
	var id int64
	err = d.QueryRow(
		`INSERT INTO exec_profiles (name, kind, host, port, username, auth_kind, ssh_key, ssh_password, host_key, remote_root, upstream_proxy, concurrency, enabled)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) RETURNING id`,
		p.Name, p.Kind, p.Host, p.Port, p.Username, p.AuthKind, key, pass,
		p.HostKey, p.RemoteRoot, p.UpstreamProxy, p.Concurrency, p.Enabled,
	).Scan(&id)
	return id, err
}

// ListExecProfiles lists all profiles, name-ordered, secrets redacted.
func (d *DB) ListExecProfiles() ([]ExecProfile, error) {
	rows, err := d.Query(`SELECT ` + execProfileCols + ` FROM exec_profiles ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ExecProfile
	for rows.Next() {
		p, err := scanExecProfile(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// GetExecProfile reads one profile, secrets redacted.
func (d *DB) GetExecProfile(id int64) (ExecProfile, error) {
	return scanExecProfile(d.QueryRow(`SELECT `+execProfileCols+` FROM exec_profiles WHERE id=$1`, id))
}

// ExecProfileByName reads one profile by name, secrets redacted.
func (d *DB) ExecProfileByName(name string) (ExecProfile, error) {
	return scanExecProfile(d.QueryRow(`SELECT `+execProfileCols+` FROM exec_profiles WHERE name=$1`, strings.ToLower(strings.TrimSpace(name))))
}

// ExecProfilePatch carries optional profile updates; nil fields keep their
// stored value. Empty-string pointers clear text fields; the secret pointers
// re-seal only when non-nil.
type ExecProfilePatch struct {
	Name          *string
	Host          *string
	Port          *int
	Username      *string
	AuthKind      *string
	SSHKey        *string
	SSHPassword   *string
	HostKey       *string
	RemoteRoot    *string
	UpstreamProxy *string
	Concurrency   *int
	Enabled       *bool
}

// UpdateExecProfile applies a patch and returns the updated profile (secrets
// redacted). The row is re-validated as a whole so a patch cannot assemble an
// invalid profile from individually-valid pieces.
func (d *DB) UpdateExecProfile(id int64, patch ExecProfilePatch) (ExecProfile, error) {
	cur, err := scanExecProfile(d.QueryRow(`SELECT `+execProfileCols+` FROM exec_profiles WHERE id=$1`, id))
	if err != nil {
		return ExecProfile{}, err
	}
	if patch.Name != nil {
		cur.Name = *patch.Name
	}
	if patch.Host != nil {
		cur.Host = *patch.Host
	}
	if patch.Port != nil {
		cur.Port = *patch.Port
	}
	if patch.Username != nil {
		cur.Username = *patch.Username
	}
	if patch.AuthKind != nil {
		cur.AuthKind = *patch.AuthKind
	}
	if patch.HostKey != nil {
		cur.HostKey = *patch.HostKey
	}
	if patch.RemoteRoot != nil {
		cur.RemoteRoot = *patch.RemoteRoot
	}
	if patch.UpstreamProxy != nil {
		cur.UpstreamProxy = *patch.UpstreamProxy
	}
	if patch.Concurrency != nil {
		cur.Concurrency = *patch.Concurrency
	}
	if patch.Enabled != nil {
		cur.Enabled = *patch.Enabled
	}
	// Validation runs against the merged profile; secrets stay as stored, so a
	// patch that flips auth_kind without a matching secret is refused by the
	// runner at connect time with a clear error (presence is create-time only).
	if err := ValidateExecProfile(&cur, false); err != nil {
		return ExecProfile{}, err
	}
	sets := []string{`name=$2`, `host=$3`, `port=$4`, `username=$5`, `auth_kind=$6`, `host_key=$7`, `remote_root=$8`, `upstream_proxy=$9`, `concurrency=$10`, `enabled=$11`, `updated_at=now()`}
	args := []any{id, cur.Name, cur.Host, cur.Port, cur.Username, cur.AuthKind, cur.HostKey, cur.RemoteRoot, cur.UpstreamProxy, cur.Concurrency, cur.Enabled}
	if patch.SSHKey != nil {
		sealed, err := sealSecret(colExecSSHKey, *patch.SSHKey)
		if err != nil {
			return ExecProfile{}, fmt.Errorf("seal ssh key: %w", err)
		}
		args = append(args, sealed)
		sets = append(sets, fmt.Sprintf(`ssh_key=$%d`, len(args)))
	}
	if patch.SSHPassword != nil {
		sealed, err := sealSecret(colExecSSHPass, *patch.SSHPassword)
		if err != nil {
			return ExecProfile{}, fmt.Errorf("seal ssh password: %w", err)
		}
		args = append(args, sealed)
		sets = append(sets, fmt.Sprintf(`ssh_password=$%d`, len(args)))
	}
	res, err := d.Exec(`UPDATE exec_profiles SET `+strings.Join(sets, ", ")+` WHERE id=$1`, args...)
	if err != nil {
		return ExecProfile{}, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ExecProfile{}, sql.ErrNoRows
	}
	return d.GetExecProfile(id)
}

// DeleteExecProfile removes one profile. Route rules cascade; tasks bound to it
// fall back to the default runner (ON DELETE SET NULL).
func (d *DB) DeleteExecProfile(id int64) error {
	res, err := d.Exec(`DELETE FROM exec_profiles WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// ExecProfileSecrets returns the opened SSH key and password for the runner.
// This is the only read path that decrypts; it is never exposed over the API.
func (d *DB) ExecProfileSecrets(id int64) (sshKey, sshPassword string, err error) {
	var rawKey, rawPass string
	err = d.QueryRow(`SELECT ssh_key, ssh_password FROM exec_profiles WHERE id=$1`, id).Scan(&rawKey, &rawPass)
	if err != nil {
		return "", "", err
	}
	if sshKey, err = openSecret(colExecSSHKey, rawKey); err != nil {
		return "", "", err
	}
	if sshPassword, err = openSecret(colExecSSHPass, rawPass); err != nil {
		return "", "", err
	}
	return sshKey, sshPassword, nil
}

// RecordExecProfileHostKey pins the host public key observed on first connect
// (TOFU). A key is only ever written when the column is empty: a stored key is
// never overwritten through this path.
func (d *DB) RecordExecProfileHostKey(id int64, hostKey string) (bool, error) {
	res, err := d.Exec(`UPDATE exec_profiles SET host_key=$2, updated_at=now() WHERE id=$1 AND host_key=''`, id, hostKey)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// ExecRouteRule binds an argv[0] basename prefix to a profile (hashcat → gpu).
type ExecRouteRule struct {
	ID         int64     `json:"id"`
	ArgvPrefix string    `json:"argv_prefix"`
	ProfileID  int64     `json:"profile_id"`
	CreatedAt  time.Time `json:"created_at"`
}

// SetExecRouteRule upserts one prefix rule. The prefix is normalized to the
// lowercase basename form the router matches against.
func (d *DB) SetExecRouteRule(prefix string, profileID int64) error {
	prefix = normalizeArgvPrefix(prefix)
	if prefix == "" {
		return errors.New("argv_prefix is required")
	}
	_, err := d.Exec(
		`INSERT INTO exec_route_rules (argv_prefix, profile_id) VALUES ($1,$2)
		 ON CONFLICT (argv_prefix) DO UPDATE SET profile_id=EXCLUDED.profile_id`,
		prefix, profileID)
	return err
}

// DeleteExecRouteRule removes one rule by prefix.
func (d *DB) DeleteExecRouteRule(prefix string) error {
	res, err := d.Exec(`DELETE FROM exec_route_rules WHERE argv_prefix=$1`, normalizeArgvPrefix(prefix))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// ListExecRouteRules lists all rules, longest prefix first (match order).
func (d *DB) ListExecRouteRules() ([]ExecRouteRule, error) {
	rows, err := d.Query(`SELECT id, argv_prefix, profile_id, created_at FROM exec_route_rules ORDER BY length(argv_prefix) DESC, argv_prefix`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ExecRouteRule
	for rows.Next() {
		var r ExecRouteRule
		if err := rows.Scan(&r.ID, &r.ArgvPrefix, &r.ProfileID, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// normalizeArgvPrefix reduces an argv[0] ("hashcat", "/usr/bin/hashcat",
// "hashcat.exe") to the lowercase basename a rule matches.
func normalizeArgvPrefix(argv0 string) string {
	argv0 = strings.ToLower(strings.TrimSpace(argv0))
	if argv0 == "" {
		return ""
	}
	return strings.TrimSuffix(path.Base(strings.ReplaceAll(argv0, `\`, "/")), ".exe")
}

// ResolveExecRoute returns the profile id bound to argv0's longest matching
// prefix, if any. Rules are read longest-first, so the first prefix match wins.
func (d *DB) ResolveExecRoute(argv0 string) (int64, bool, error) {
	base := normalizeArgvPrefix(argv0)
	if base == "" {
		return 0, false, nil
	}
	rules, err := d.ListExecRouteRules()
	if err != nil {
		return 0, false, err
	}
	for _, r := range rules {
		if strings.HasPrefix(base, r.ArgvPrefix) {
			return r.ProfileID, true, nil
		}
	}
	return 0, false, nil
}

// TaskExecProfile reads a task's profile binding (nil = default runner).
func (d *DB) TaskExecProfile(taskID int64) (*int64, error) {
	var pid *int64
	err := d.QueryRow(`SELECT exec_profile_id FROM tasks WHERE id=$1`, taskID).Scan(&pid)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return pid, err
}

// ExecProfileUsable is the resolve-time guard: the profile must exist and be
// enabled. kind is returned so the router can dispatch ssh vs local.
func (d *DB) ExecProfileUsable(id int64) (kind string, err error) {
	var enabled bool
	err = d.QueryRow(`SELECT kind, enabled FROM exec_profiles WHERE id=$1`, id).Scan(&kind, &enabled)
	if errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("execution profile %d does not exist", id)
	}
	if err != nil {
		return "", err
	}
	if !enabled {
		return "", fmt.Errorf("execution profile %d is disabled", id)
	}
	return kind, nil
}

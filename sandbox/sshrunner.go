package sandbox

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// WS3 (docs/fork/DESIGN.md §4): SSHRunner executes sandbox.ExecRequest on a
// remote host over SSH from the panel process, so an agent's shell calls can be
// routed to a dedicated box (external Kali VM, GPU hashcat server, per-client
// internal VM) instead of the local worker container. It deliberately mirrors
// the Backend surface (Exec/Kill/Delete/Ping/WorkerCount) so the panel-side
// ExecRouter can treat it like another runner.

// SSH profile kinds (mirrors db.ExecProfileSSH/Local; sandbox must not import db).
const (
	SSHProfileKindSSH   = "ssh"
	SSHProfileKindLocal = "local"
)

// SSH auth kinds (mirrors db.ExecAuthKey/ExecAuthPassword).
const (
	SSHAuthKey      = "key"
	SSHAuthPassword = "password"
)

// SSHTranscript is the audit record of one SSH exec: the MITM proxy never sees
// this traffic, so this is the evidence trail (WS3 §4.6). Secrets never appear
// here: EnvKeys records names only, and the bodies are capped tails + hashes.
type SSHTranscript struct {
	TaskID       string
	ProfileID    int64
	ProfileName  string
	IntentID     int64 // exploration intent this exec belonged to (0 = unknown)
	Argv         []string
	Workdir      string
	EnvKeys      []string
	StartedAt    time.Time
	DurationMS   int64
	ExitCode     int
	TimedOut     bool
	Truncated    bool
	StdoutSHA256 string
	StderrSHA256 string
	StdoutTail   string
	StderrTail   string
}

// SSHProfile is one profile's connection + policy config. KeyPEM/Password are
// opened secrets handed over by the server layer at resolve time; they live in
// memory only.
type SSHProfile struct {
	ID            int64
	Name          string
	Host          string
	Port          int
	Username      string
	AuthKind      string // SSHAuthKey | SSHAuthPassword
	KeyPEM        string
	Password      string
	HostKey       string // pinned host public key (authorized_keys format); "" = TOFU
	RemoteRoot    string
	UpstreamProxy string
	Concurrency   int

	// OnHostKeyTOFU is called when no key is pinned yet: it receives the
	// host's public key in authorized_keys format and decides whether to
	// accept (and, in the server layer, persist) it.
	OnHostKeyTOFU func(authorizedKey string) (bool, error)
	// OnTranscript receives the audit record of every finished exec.
	OnTranscript func(SSHTranscript)
	// OnSyncNote reports workspace sync milestones for the activity log.
	OnSyncNote func(taskID, note string)
}

// ErrSSHHostKeyChanged is a hard error: a pinned host key no longer matches.
var ErrSSHHostKeyChanged = errors.New("ssh host key does not match the pinned key")

// ErrSSHHostKeyRejected means the TOFU callback declined the first-seen key.
var ErrSSHHostKeyRejected = errors.New("ssh host key rejected on first connect")

// SSHRunner runs execs for one SSH profile.
type SSHRunner struct {
	prof SSHProfile
	sem  chan struct{}

	mu     sync.Mutex
	live   map[string]map[*liveSession]struct{} // taskID -> live sessions
	synced map[string]bool                      // taskID workspace pushed at least once

	// resolvedRoot caches the RemoteRoot with a leading "~" expanded against
	// the remote home (see resolveRemoteRoot).
	resolvedRoot string

	// dial is the network seam (in-process server in tests).
	dial func(ctx context.Context) (*ssh.Client, error)
}

// liveSession is one in-flight remote command: the session (closed on Kill when
// no PID was observed yet) plus the wrapper PID once its line was parsed.
type liveSession struct {
	sess *ssh.Session
	dir  string

	mu  sync.Mutex
	pid int
}

func (s *liveSession) setPID(pid int) {
	s.mu.Lock()
	s.pid = pid
	s.mu.Unlock()
}

func (s *liveSession) getPID() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pid
}

// NewSSHRunner builds a runner for a validated profile.
func NewSSHRunner(prof SSHProfile) (*SSHRunner, error) {
	if prof.Host == "" || prof.Username == "" {
		return nil, errors.New("ssh profile needs host and username")
	}
	if prof.Port <= 0 {
		prof.Port = 22
	}
	if prof.Concurrency <= 0 {
		prof.Concurrency = 4
	}
	if strings.TrimSpace(prof.RemoteRoot) == "" {
		prof.RemoteRoot = "~/.artex/tasks"
	}
	r := &SSHRunner{
		prof:   prof,
		sem:    make(chan struct{}, prof.Concurrency),
		live:   map[string]map[*liveSession]struct{}{},
		synced: map[string]bool{},
	}
	r.dial = r.dialSSH
	return r, nil
}

// joinRemoteRoot expands a leading "~" in root against the remote home. The
// runner quotes remote paths for the shell (quoteArgv), which disables tilde
// expansion, so "~" must be resolved over the wire instead — otherwise
// mkdir -p creates a literal "~" directory inside the home directory.
func joinRemoteRoot(home, root string) string {
	if root == "~" {
		return home
	}
	if strings.HasPrefix(root, "~/") {
		return strings.TrimRight(home, "/") + root[1:]
	}
	return root
}

// resolveRemoteRoot resolves a "~/"-prefixed RemoteRoot against the remote
// home directory (login cwd) once per runner and caches the result.
func (r *SSHRunner) resolveRemoteRoot(client *ssh.Client) error {
	if !strings.HasPrefix(r.prof.RemoteRoot, "~") {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.resolvedRoot != "" {
		return nil
	}
	sess, err := client.NewSession()
	if err != nil {
		return err
	}
	defer sess.Close()
	out, err := sess.Output("pwd")
	if err != nil {
		return fmt.Errorf("resolve remote home: %w", err)
	}
	home := strings.TrimSpace(string(out))
	if !strings.HasPrefix(home, "/") {
		return fmt.Errorf("resolve remote home: unexpected login directory %q", home)
	}
	r.resolvedRoot = joinRemoteRoot(home, r.prof.RemoteRoot)
	return nil
}

// remoteRootAbs returns the resolved root when available (after the first
// dial), falling back to the configured value.
func (r *SSHRunner) remoteRootAbs() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.resolvedRoot != "" {
		return r.resolvedRoot
	}
	return r.prof.RemoteRoot
}

// Profile returns a copy of the runner's profile (secrets included: callers are
// trusted in-process layers only).
func (r *SSHRunner) Profile() SSHProfile { return r.prof }

// WorkerCount mirrors Backend.WorkerCount: the profile's concurrency cap.
func (r *SSHRunner) WorkerCount() int { return cap(r.sem) }

// Ping verifies SSH connectivity and auth with a cheap remote command.
func (r *SSHRunner) Ping(ctx context.Context) error {
	client, err := r.dial(ctx)
	if err != nil {
		return err
	}
	defer client.Close()
	sess, err := client.NewSession()
	if err != nil {
		return err
	}
	defer sess.Close()
	return sess.Run("true")
}

// PingInfo verifies connectivity like Ping and returns the remote `uname -a`
// line as proof of execution (capped; it is remote-supplied data).
func (r *SSHRunner) PingInfo(ctx context.Context) (string, error) {
	client, err := r.dial(ctx)
	if err != nil {
		return "", err
	}
	defer client.Close()
	sess, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer sess.Close()
	out, err := sess.Output("uname -a")
	if err != nil {
		return "", err
	}
	s := strings.TrimSpace(string(out))
	if len(s) > 300 {
		s = s[:300]
	}
	return s, nil
}

func (r *SSHRunner) dialSSH(ctx context.Context) (*ssh.Client, error) {
	cfg, err := r.clientConfig()
	if err != nil {
		return nil, err
	}
	addr := net.JoinHostPort(r.prof.Host, strconv.Itoa(r.prof.Port))
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("ssh dial %s: %w", addr, err)
	}
	c, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("ssh handshake %s: %w", addr, err)
	}
	return ssh.NewClient(c, chans, reqs), nil
}

func (r *SSHRunner) clientConfig() (*ssh.ClientConfig, error) {
	cfg := &ssh.ClientConfig{
		User:            r.prof.Username,
		HostKeyCallback: r.hostKeyCallback,
		Timeout:         15 * time.Second,
	}
	switch r.prof.AuthKind {
	case SSHAuthKey:
		signer, err := ssh.ParsePrivateKey([]byte(r.prof.KeyPEM))
		if err != nil {
			return nil, fmt.Errorf("parse ssh private key: %w", err)
		}
		cfg.Auth = []ssh.AuthMethod{ssh.PublicKeys(signer)}
	case SSHAuthPassword:
		cfg.Auth = []ssh.AuthMethod{ssh.Password(r.prof.Password)}
	default:
		return nil, fmt.Errorf("invalid ssh auth kind %q", r.prof.AuthKind)
	}
	return cfg, nil
}

// hostKeyCallback enforces the pinned key, or TOFU-records the first-seen one.
func (r *SSHRunner) hostKeyCallback(_ string, _ net.Addr, key ssh.PublicKey) error {
	got := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
	pinned := strings.TrimSpace(r.prof.HostKey)
	if pinned != "" {
		if got != pinned {
			return fmt.Errorf("%w (profile %q)", ErrSSHHostKeyChanged, r.prof.Name)
		}
		return nil
	}
	if r.prof.OnHostKeyTOFU == nil {
		return fmt.Errorf("%w: no pinned host key and no TOFU handler (profile %q)", ErrSSHHostKeyRejected, r.prof.Name)
	}
	accept, err := r.prof.OnHostKeyTOFU(got)
	if err != nil {
		return err
	}
	if !accept {
		return fmt.Errorf("%w (profile %q)", ErrSSHHostKeyRejected, r.prof.Name)
	}
	// TOFU accepted: pin it for subsequent connections on this runner too.
	r.prof.HostKey = got
	return nil
}

// remoteDir maps an ExecRequest workdir ("/workspace[/sub]") onto
// remoteRoot/taskID/sub, never escaping the task root. A workdir that is not
// /workspace or below (invalid container path, traversal) maps to the root.
func (r *SSHRunner) remoteDir(taskID, workdir string) string {
	root := strings.TrimRight(r.remoteRootAbs(), "/")
	base := root + "/" + taskID
	if workdir != "/workspace" && !strings.HasPrefix(workdir, "/workspace/") {
		return base
	}
	sub := strings.TrimPrefix(workdir, "/workspace/")
	if sub == "" {
		return base
	}
	clean := path.Clean(sub)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
		return base
	}
	return base + "/" + clean
}

// quoteArgv single-quote-escapes every argv element for sh.
func quoteArgv(argv []string) string {
	var b strings.Builder
	for i, a := range argv {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteByte('\'')
		b.WriteString(strings.ReplaceAll(a, `'`, `'\''`))
		b.WriteByte('\'')
	}
	return b.String()
}

// remoteCommand builds the wrapper line: enter the task dir, apply env, run the
// command under a new session (setsid when available) so Kill can take the whole
// process group, and print the wrapper PID as the first stdout line so Kill can
// find it.
func (r *SSHRunner) remoteCommand(dir string, env map[string]string, argv []string) string {
	var b strings.Builder
	b.WriteString("mkdir -p ")
	b.WriteString(quoteArgv([]string{dir}))
	b.WriteString(" && cd ")
	b.WriteString(quoteArgv([]string{dir}))
	b.WriteString(" && ")
	if len(env) > 0 {
		keys := make([]string, 0, len(env))
		for k := range env {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteString("env")
		for _, k := range keys {
			b.WriteByte(' ')
			b.WriteString(k)
			b.WriteByte('=')
			b.WriteString(quoteArgv([]string{env[k]}))
		}
		b.WriteByte(' ')
	}
	// Avoid an outer if/then entirely: some SSH login-shell setups reject it
	// before the explicit sh wrapper runs. &&/|| gives us the same setsid
	// fallback in every POSIX shell without that parser dependency.
	inner := `echo $$; command -v setsid >/dev/null 2>&1 && exec setsid "$@" || exec "$@"`
	b.WriteString("sh -c ")
	b.WriteString(quoteArgv([]string{inner}))
	b.WriteString(" -- ")
	b.WriteString(quoteArgv(argv))
	return b.String()
}

// sessionCommand explicitly runs the wrapper under POSIX sh. OpenSSH normally
// uses the account's login shell; some zsh configurations reject the inline
// if/then wrapper before our inner sh is reached.
func sessionCommand(command string) string {
	return "sh -c " + quoteArgv([]string{command})
}

// profileEnv merges the request env (already FilterPanelEnv'd) with the
// profile-level settings; the upstream proxy wins over panel values so routed
// traffic goes through the configured egress (WS3 §4.2).
func (r *SSHRunner) profileEnv(env map[string]string) map[string]string {
	out := make(map[string]string, len(env)+4)
	for k, v := range env {
		out[k] = v
	}
	if p := strings.TrimSpace(r.prof.UpstreamProxy); p != "" {
		out["HTTP_PROXY"] = p
		out["HTTPS_PROXY"] = p
		out["http_proxy"] = p
		out["https_proxy"] = p
	}
	return out
}

// limitedBuffer caps captured output at MaxOutputBytes, flagging truncation.
type limitedBuffer struct {
	buf       bytes.Buffer
	truncated bool
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	remaining := MaxOutputBytes - l.buf.Len()
	if remaining <= 0 {
		l.truncated = true
		return len(p), nil
	}
	if len(p) > remaining {
		l.buf.Write(p[:remaining])
		l.truncated = true
		return len(p), nil
	}
	return l.buf.Write(p)
}

// pidLineWriter parses the wrapper's first stdout line (the PID), reports it,
// and forwards only the remaining bytes to the captured output.
type pidLineWriter struct {
	dst    *limitedBuffer
	onPID  func(pid int)
	mu     sync.Mutex
	prefix []byte
	done   bool
}

func (w *pidLineWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.done {
		return w.dst.Write(p)
	}
	w.prefix = append(w.prefix, p...)
	if i := bytes.IndexByte(w.prefix, '\n'); i >= 0 {
		line := strings.TrimSpace(string(w.prefix[:i]))
		if pid, err := strconv.Atoi(line); err == nil && pid > 0 {
			w.onPID(pid)
		}
		rest := w.prefix[i+1:]
		w.prefix = nil
		w.done = true
		if len(rest) > 0 {
			if _, err := w.dst.Write(rest); err != nil {
				return len(p), err
			}
		}
		return len(p), nil
	}
	if len(w.prefix) > 64 {
		// Not a PID line after all (a command that starts printing immediately):
		// flush as output and stop looking.
		rest := w.prefix
		w.prefix = nil
		w.done = true
		if _, err := w.dst.Write(rest); err != nil {
			return len(p), err
		}
	}
	return len(p), nil
}

func tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}

func sshSHA256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// Exec runs the request on the remote host. The workspace is pushed before the
// first exec of a task and pulled back after every exec (WS3 §4.5).
func (r *SSHRunner) Exec(ctx context.Context, taskID string, req ExecRequest) (ExecResponse, error) {
	select {
	case r.sem <- struct{}{}:
		defer func() { <-r.sem }()
	case <-ctx.Done():
		return ExecResponse{}, ctx.Err()
	}

	started := time.Now()
	resp := ExecResponse{}
	defer func() {
		if r.prof.OnTranscript != nil {
			envKeys := make([]string, 0, len(req.Env))
			for k := range req.Env {
				envKeys = append(envKeys, k)
			}
			sort.Strings(envKeys)
			r.prof.OnTranscript(SSHTranscript{
				TaskID:       taskID,
				ProfileID:    r.prof.ID,
				ProfileName:  r.prof.Name,
				IntentID:     req.IntentID,
				Argv:         append([]string(nil), req.Argv...),
				Workdir:      req.Workdir,
				EnvKeys:      envKeys,
				StartedAt:    started,
				DurationMS:   time.Since(started).Milliseconds(),
				ExitCode:     resp.ExitCode,
				TimedOut:     resp.TimedOut,
				Truncated:    resp.Truncated,
				StdoutSHA256: sshSHA256Hex(resp.Stdout),
				StderrSHA256: sshSHA256Hex(resp.Stderr),
				StdoutTail:   tail(resp.Stdout, 4096),
				StderrTail:   tail(resp.Stderr, 4096),
			})
		}
	}()

	client, err := r.dial(ctx)
	if err != nil {
		return resp, err
	}
	defer client.Close()

	if err := r.resolveRemoteRoot(client); err != nil {
		return resp, err
	}
	dir := r.remoteDir(taskID, req.Workdir)

	// Push-on-first-exec: mirror the panel task workspace up (WS3 §4.5).
	if req.LocalTaskDir != "" && !r.isSynced(taskID) {
		if err := r.pushWorkspace(ctx, client, taskID, req.LocalTaskDir, dir); err != nil {
			return resp, fmt.Errorf("workspace push: %w", err)
		}
		r.markSynced(taskID)
	}

	cmd := r.remoteCommand(dir, r.profileEnv(req.Env), req.Argv)

	timeout := time.Duration(req.TimeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = time.Duration(DefaultTimeoutMS) * time.Millisecond
	}
	if timeout > time.Duration(MaxTimeoutMS)*time.Millisecond {
		timeout = time.Duration(MaxTimeoutMS) * time.Millisecond
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	stdout := &limitedBuffer{}
	stderr := &limitedBuffer{}
	ls := &liveSession{dir: dir}
	sess, err := client.NewSession()
	if err != nil {
		return resp, err
	}
	ls.sess = sess
	lsOut := &pidLineWriter{dst: stdout, onPID: ls.setPID}
	sess.Stdout = lsOut
	sess.Stderr = stderr
	if err := sess.Start(sessionCommand(cmd)); err != nil {
		sess.Close()
		return resp, fmt.Errorf("ssh exec start: %w", err)
	}
	r.track(taskID, ls)
	defer r.untrack(taskID, ls)

	waitCh := make(chan error, 1)
	go func() { waitCh <- sess.Wait() }()

	select {
	case werr := <-waitCh:
		sess.Close()
		resp.ExitCode = exitCodeOf(werr)
	case <-runCtx.Done():
		resp.TimedOut = errors.Is(runCtx.Err(), context.DeadlineExceeded)
		r.killRemote(client, ls.getPID())
		sess.Close()
		<-waitCh
		resp.ExitCode = -1
	}
	resp.Stdout = stdout.buf.String()
	resp.Stderr = stderr.buf.String()
	resp.Truncated = stdout.truncated || stderr.truncated
	resp.DurationMS = time.Since(started).Milliseconds()

	// Pull-after-exec: bring changed files back so evidence lands in the panel
	// task workspace even when the run was killed. A sync failure never masks
	// the exec result; it is recorded as a sync note instead.
	if req.LocalTaskDir != "" {
		if perr := r.pullWorkspace(context.WithoutCancel(ctx), client, taskID, req.LocalTaskDir, dir); perr != nil && r.prof.OnSyncNote != nil {
			r.prof.OnSyncNote(taskID, fmt.Sprintf("workspace pull failed: %v", perr))
		}
	}
	return resp, nil
}

// exitCodeOf maps a session wait error onto a process exit code.
func exitCodeOf(waitErr error) int {
	if waitErr == nil {
		return 0
	}
	var ee *ssh.ExitError
	if errors.As(waitErr, &ee) {
		return ee.ExitStatus()
	}
	return -1
}

func (r *SSHRunner) isSynced(taskID string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.synced[taskID]
}

func (r *SSHRunner) markSynced(taskID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.synced[taskID] = true
}

func (r *SSHRunner) track(taskID string, ls *liveSession) {
	r.mu.Lock()
	defer r.mu.Unlock()
	m := r.live[taskID]
	if m == nil {
		m = map[*liveSession]struct{}{}
		r.live[taskID] = m
	}
	m[ls] = struct{}{}
}

func (r *SSHRunner) untrack(taskID string, ls *liveSession) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if m := r.live[taskID]; m != nil {
		delete(m, ls)
		if len(m) == 0 {
			delete(r.live, taskID)
		}
	}
}

// killRemote best-effort kills the remote process group (setsid path), falling
// back to the process and its direct children (no-setsid path, e.g. macOS).
func (r *SSHRunner) killRemote(client *ssh.Client, pid int) {
	if pid <= 0 {
		return
	}
	sess, err := client.NewSession()
	if err != nil {
		return
	}
	defer sess.Close()
	spid := strconv.Itoa(pid)
	_ = sess.Run(`kill -KILL -- -` + spid + ` 2>/dev/null || { pkill -KILL -P ` + spid + ` 2>/dev/null; kill -KILL ` + spid + ` 2>/dev/null; }; true`)
}

// HasTask reports whether this runner has any state for the task (live sessions
// or a pushed workspace): the router uses it to fan Kill/Delete out only to
// runners the task actually touched.
func (r *SSHRunner) HasTask(taskID string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.synced[taskID] || len(r.live[taskID]) > 0
}

// Kill terminates every live session of the task (on a fresh connection: the
// ones running the execs may be saturated).
func (r *SSHRunner) Kill(ctx context.Context, taskID string) error {
	r.mu.Lock()
	sessions := make([]*liveSession, 0, len(r.live[taskID]))
	for ls := range r.live[taskID] {
		sessions = append(sessions, ls)
	}
	r.mu.Unlock()
	if len(sessions) == 0 {
		return nil
	}
	client, err := r.dial(ctx)
	if err != nil {
		// Even without a fresh connection, closing the sessions interrupts the
		// remote commands (channel close reaches the remote shell).
		for _, ls := range sessions {
			ls.sess.Close()
		}
		return err
	}
	defer client.Close()
	for _, ls := range sessions {
		if pid := ls.getPID(); pid > 0 {
			r.killRemote(client, pid)
		} else {
			ls.sess.Close()
		}
	}
	return nil
}

// Delete removes the task's remote workspace and drops the sync marker.
func (r *SSHRunner) Delete(ctx context.Context, taskID string) error {
	r.mu.Lock()
	delete(r.synced, taskID)
	r.mu.Unlock()
	client, err := r.dial(ctx)
	if err != nil {
		return err
	}
	defer client.Close()
	if err := r.resolveRemoteRoot(client); err != nil {
		return err
	}
	sess, err := client.NewSession()
	if err != nil {
		return err
	}
	defer sess.Close()
	return sess.Run("rm -rf " + quoteArgv([]string{r.remoteDir(taskID, "")}))
}

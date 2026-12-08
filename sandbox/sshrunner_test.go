package sandbox

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestQuoteArgv(t *testing.T) {
	got := quoteArgv([]string{"nmap", "-sV", "10.0.0.0/24", "it's"})
	want := `'nmap' '-sV' '10.0.0.0/24' 'it'\''s'`
	if got != want {
		t.Fatalf("quoteArgv = %q, want %q", got, want)
	}
}

func TestRemoteDirMapping(t *testing.T) {
	r, err := NewSSHRunner(SSHProfile{Host: "h", Username: "u", AuthKind: SSHAuthPassword, Password: "x", RemoteRoot: "/opt/artex/tasks"})
	if err != nil {
		t.Fatal(err)
	}
	for in, want := range map[string]string{
		"":                  "/opt/artex/tasks/7",
		"/workspace":        "/opt/artex/tasks/7",
		"/workspace/sub":    "/opt/artex/tasks/7/sub",
		"/workspace/a/b":    "/opt/artex/tasks/7/a/b",
		"/workspace/../x":   "/opt/artex/tasks/7",
		"/etc":              "/opt/artex/tasks/7",
		"/workspace/../../": "/opt/artex/tasks/7",
	} {
		if got := r.remoteDir("7", in); got != want {
			t.Errorf("remoteDir(7, %q) = %q, want %q", in, got, want)
		}
	}
}

func TestRemoteCommandShape(t *testing.T) {
	r, err := NewSSHRunner(SSHProfile{Host: "h", Username: "u", AuthKind: SSHAuthPassword, Password: "x", RemoteRoot: "/srv/tasks"})
	if err != nil {
		t.Fatal(err)
	}
	cmd := r.remoteCommand("/srv/tasks/9", map[string]string{"FOO": "b'ar"}, []string{"hashcat", "-m", "0", "hashes.txt"})
	for _, want := range []string{
		"mkdir -p '/srv/tasks/9'", "cd '/srv/tasks/9'",
		`env FOO='b'\''ar'`, `command -v setsid`, `exec setsid "$@" || exec "$@"`, `-- 'hashcat' '-m' '0' 'hashes.txt'`,
	} {
		if !strings.Contains(cmd, want) {
			t.Errorf("remoteCommand missing %q:\n%s", want, cmd)
		}
	}
	session := sessionCommand(cmd)
	if !strings.HasPrefix(session, "sh -c '") || !strings.Contains(session, "command -v setsid") || strings.Contains(session, "then") {
		t.Fatalf("session command must isolate a conditional-free wrapper from the login shell:\n%s", session)
	}
}

func TestProfileEnvProxyWins(t *testing.T) {
	r, err := NewSSHRunner(SSHProfile{Host: "h", Username: "u", AuthKind: SSHAuthPassword, Password: "x", UpstreamProxy: "http://squid:3128"})
	if err != nil {
		t.Fatal(err)
	}
	env := r.profileEnv(map[string]string{"HTTP_PROXY": "http://panel:8080", "A": "1"})
	if env["HTTP_PROXY"] != "http://squid:3128" || env["https_proxy"] != "http://squid:3128" {
		t.Fatalf("profile proxy must override panel env: %+v", env)
	}
	if env["A"] != "1" {
		t.Fatalf("panel env dropped: %+v", env)
	}
}

func TestPidLineWriter(t *testing.T) {
	buf := &limitedBuffer{}
	var pid int
	w := &pidLineWriter{dst: buf, onPID: func(p int) { pid = p }}
	if _, err := w.Write([]byte("4321\nhel")); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("lo\n")); err != nil {
		t.Fatal(err)
	}
	if pid != 4321 {
		t.Fatalf("pid = %d, want 4321", pid)
	}
	if got := buf.buf.String(); got != "hello\n" {
		t.Fatalf("captured %q, want the output without the pid line", got)
	}

	// No pid line: the prefix is flushed as output after 64 bytes.
	buf2 := &limitedBuffer{}
	w2 := &pidLineWriter{dst: buf2, onPID: func(p int) { t.Error("pid must not parse") }}
	big := strings.Repeat("x", 100)
	if _, err := w2.Write([]byte(big)); err != nil {
		t.Fatal(err)
	}
	if got := buf2.buf.String(); got != big {
		t.Fatalf("non-pid prefix must be forwarded, got %q", got)
	}
}

func TestLimitedBufferCap(t *testing.T) {
	l := &limitedBuffer{}
	if _, err := l.Write([]byte(strings.Repeat("a", MaxOutputBytes))); err != nil {
		t.Fatal(err)
	}
	if l.truncated {
		t.Fatal("exactly at cap must not flag truncation")
	}
	if _, err := l.Write([]byte("b")); err != nil {
		t.Fatal(err)
	}
	if !l.truncated || l.buf.Len() != MaxOutputBytes {
		t.Fatalf("cap: truncated=%v len=%d", l.truncated, l.buf.Len())
	}
}

func TestHostKeyCallbackTOFUAndPin(t *testing.T) {
	key := testSigner(t)
	pub := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key.PublicKey())))

	// TOFU accepted: pins on the runner.
	var seen string
	r, err := NewSSHRunner(SSHProfile{
		Host: "h", Username: "u", AuthKind: SSHAuthPassword, Password: "x",
		OnHostKeyTOFU: func(k string) (bool, error) { seen = k; return true, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.hostKeyCallback("", nil, key.PublicKey()); err != nil {
		t.Fatal(err)
	}
	if seen != pub || r.prof.HostKey != pub {
		t.Fatalf("TOFU did not pin: seen=%q stored=%q", seen, r.prof.HostKey)
	}

	// Pinned match passes; a different key is the hard error.
	if err := r.hostKeyCallback("", nil, key.PublicKey()); err != nil {
		t.Fatal(err)
	}
	other := testSigner(t)
	if err := r.hostKeyCallback("", nil, other.PublicKey()); !errors.Is(err, ErrSSHHostKeyChanged) {
		t.Fatalf("want ErrSSHHostKeyChanged, got %v", err)
	}

	// No pin + no TOFU handler: rejected.
	bare, err := NewSSHRunner(SSHProfile{Host: "h", Username: "u", AuthKind: SSHAuthPassword, Password: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if err := bare.hostKeyCallback("", nil, key.PublicKey()); !errors.Is(err, ErrSSHHostKeyRejected) {
		t.Fatalf("want ErrSSHHostKeyRejected, got %v", err)
	}
}

func testSigner(t *testing.T) ssh.Signer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

// --- in-process SSH server for the exec/kill flow ---

// fakeSSHServer answers "exec" requests: the command string selects a canned
// behavior (echo, fail, block-until-close). It stands in for a remote sshd so
// the runner's session, transcript, and kill plumbing are exercised for real.
type fakeSSHServer struct {
	addr    string
	hostKey ssh.Signer

	mu       sync.Mutex
	commands []string
	closed   chan string // receives the command of every session whose channel closed
}

func startFakeSSHServer(t *testing.T) *fakeSSHServer {
	t.Helper()
	srv := &fakeSSHServer{hostKey: testSigner(t), closed: make(chan string, 16)}
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == "kali" && string(pass) == "hunter2" {
				return nil, nil
			}
			return nil, errors.New("bad credentials")
		},
	}
	cfg.AddHostKey(srv.hostKey)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv.addr = ln.Addr().String()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go srv.serveConn(cfg, conn)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return srv
}

func (s *fakeSSHServer) serveConn(cfg *ssh.ServerConfig, conn net.Conn) {
	_, chans, reqs, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	for ch := range chans {
		if ch.ChannelType() != "session" {
			ch.Reject(ssh.UnknownChannelType, "only session")
			continue
		}
		channel, requests, err := ch.Accept()
		if err != nil {
			continue
		}
		go s.serveSession(channel, requests)
	}
}

func (s *fakeSSHServer) serveSession(channel ssh.Channel, requests <-chan *ssh.Request) {
	defer channel.Close()
	for req := range requests {
		if req.Type != "exec" {
			if req.WantReply {
				req.Reply(false, nil)
			}
			continue
		}
		// The exec payload is a length-prefixed string.
		cmd := ""
		if len(req.Payload) > 4 {
			cmd = string(req.Payload[4:])
		}
		s.mu.Lock()
		s.commands = append(s.commands, cmd)
		s.mu.Unlock()
		req.Reply(true, nil)
		switch {
		case cmd == "pwd":
			// resolveRemoteRoot probe: answer with a realistic login home.
			io.WriteString(channel, "/home/kali\n")
			channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
			return
		case strings.Contains(cmd, "BLOCK_UNTIL_CLOSE"):
			// Simulate a long-running command: print the pid line, then hold
			// until the client closes the channel (Kill/timeout path). Note the
			// client EOFs stdin right after Start (nil Stdin), so EOF on Read is
			// normal — the close arrives via the requests channel instead.
			io.WriteString(channel, "4242\n")
			for r2 := range requests {
				if r2.WantReply {
					r2.Reply(false, nil)
				}
			}
			s.closed <- cmd
			return
		case strings.Contains(cmd, "FAIL_SEVEN"):
			io.WriteString(channel, "7\nboom on stdout\n")
			channel.Stderr().Write([]byte("boom on stderr\n"))
			channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{7}))
			return // the client's Session.Wait returns only once the channel closes
		default:
			io.WriteString(channel, "1234\nhello from remote\n")
			channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
			return
		}
	}
}

func (s *fakeSSHServer) hostKeyAuthorized() string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.hostKey.PublicKey())))
}

func newTestRunner(t *testing.T, srv *fakeSSHServer, tofuSeen *string) *SSHRunner {
	t.Helper()
	host, portStr, _ := net.SplitHostPort(srv.addr)
	port, _ := strconv.Atoi(portStr)
	r, err := NewSSHRunner(SSHProfile{
		ID: 42, Name: "t-kali", Host: host, Port: port, Username: "kali",
		AuthKind: SSHAuthPassword, Password: "hunter2",
		OnHostKeyTOFU: func(k string) (bool, error) {
			if tofuSeen != nil {
				*tofuSeen = k
			}
			return true, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestSSHRunnerExecOverInProcessServer(t *testing.T) {
	srv := startFakeSSHServer(t)
	var tofuSeen string
	var transcript SSHTranscript
	r := newTestRunner(t, srv, &tofuSeen)
	r.prof.OnTranscript = func(tr SSHTranscript) { transcript = tr }

	resp, err := r.Exec(context.Background(), "11", ExecRequest{Argv: []string{"echo", "hi"}, TimeoutMS: 5000})
	if err != nil {
		t.Fatal(err)
	}
	if resp.ExitCode != 0 || resp.Stdout != "hello from remote\n" {
		t.Fatalf("resp = %+v", resp)
	}
	if tofuSeen != srv.hostKeyAuthorized() {
		t.Fatalf("TOFU saw %q, want %q", tofuSeen, srv.hostKeyAuthorized())
	}
	if r.prof.HostKey != srv.hostKeyAuthorized() {
		t.Fatal("runner must pin the TOFU key after a successful connect")
	}
	if transcript.ProfileName != "t-kali" || transcript.ExitCode != 0 || len(transcript.StdoutSHA256) != 64 {
		t.Fatalf("transcript incomplete: %+v", transcript)
	}

	// Exit status mapping.
	resp, err = r.Exec(context.Background(), "11", ExecRequest{Argv: []string{"FAIL_SEVEN"}, TimeoutMS: 5000})
	if err != nil {
		t.Fatal(err)
	}
	if resp.ExitCode != 7 || !strings.Contains(resp.Stderr, "boom on stderr") {
		t.Fatalf("exit-status mapping wrong: %+v", resp)
	}
}

func TestSSHRunnerTimeoutKillsRemote(t *testing.T) {
	srv := startFakeSSHServer(t)
	r := newTestRunner(t, srv, nil)

	started := time.Now()
	resp, err := r.Exec(context.Background(), "12", ExecRequest{Argv: []string{"BLOCK_UNTIL_CLOSE"}, TimeoutMS: 300})
	if err != nil {
		t.Fatal(err)
	}
	if !resp.TimedOut {
		t.Fatalf("want TimedOut, got %+v", resp)
	}
	if elapsed := time.Since(started); elapsed > 5*time.Second {
		t.Fatalf("timeout path took %v", elapsed)
	}
	select {
	case <-srv.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("remote session was not closed after the timeout kill")
	}
}

func TestSSHRunnerBadAuth(t *testing.T) {
	srv := startFakeSSHServer(t)
	r := newTestRunner(t, srv, nil)
	r.prof.Password = "wrong"
	if _, err := r.Exec(context.Background(), "13", ExecRequest{Argv: []string{"true"}, TimeoutMS: 5000}); err == nil {
		t.Fatal("bad credentials must fail the exec")
	}
}

func TestJoinRemoteRoot(t *testing.T) {
	for _, c := range []struct{ home, root, want string }{
		{"/home/kali", "~", "/home/kali"},
		{"/home/kali", "~/.artex/tasks", "/home/kali/.artex/tasks"},
		{"/home/kali/", "~/x", "/home/kali/x"},
		{"/home/kali", "/opt/artex", "/opt/artex"},
		{"/home/kali", "~user/x", "~user/x"}, // only bare ~ expands; ~user stays literal
	} {
		if got := joinRemoteRoot(c.home, c.root); got != c.want {
			t.Errorf("joinRemoteRoot(%q, %q) = %q, want %q", c.home, c.root, got, c.want)
		}
	}
}

// A "~/"-prefixed RemoteRoot must land in the real home once resolved, not in
// a literal "~" directory (quoted paths don't tilde-expand remotely).
func TestRemoteDirTildeResolution(t *testing.T) {
	r, err := NewSSHRunner(SSHProfile{Host: "h", Username: "u", AuthKind: SSHAuthPassword, Password: "x", RemoteRoot: "~/.artex/tasks"})
	if err != nil {
		t.Fatal(err)
	}
	// Before the first dial the mapping uses the configured root verbatim.
	if got := r.remoteDir("7", ""); got != "~/.artex/tasks/7" {
		t.Fatalf("pre-resolution remoteDir = %q", got)
	}
	r.resolvedRoot = "/home/kali/.artex/tasks" // as resolveRemoteRoot would set
	if got := r.remoteDir("7", "/workspace/sub"); got != "/home/kali/.artex/tasks/7/sub" {
		t.Fatalf("post-resolution remoteDir = %q", got)
	}
}

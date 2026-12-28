package ddpconformance

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// SUTConfig holds black-box SUT connection details and optional external hooks.
type SUTConfig struct {
	EndpointFile   string
	HomeDir        string
	ConsumerSock   string
	ProviderSock   string
	BrokerMinor    uint32
	HasBrokerMinor bool

	FocusCmd     string
	PolicyCmd    string
	BrokerCmd    string
	ProviderCmd  string
	ConsumerCmd  string
	SlowTimeouts bool
}

var (
	flagEndpoint     = flag.String("ddp.endpoint", "", "Path to DDP endpoint.json or $DICTATION_API_HOME directory (env: DDP_ENDPOINT, DICTATION_API_HOME)")
	flagConsumerSock = flag.String("ddp.consumer-sock", "", "Explicit Unix socket path for Consumer endpoint (env: DDP_CONSUMER_SOCK)")
	flagProviderSock = flag.String("ddp.provider-sock", "", "Explicit Unix socket path for Provider endpoint (env: DDP_PROVIDER_SOCK)")
	flagFocusCmd     = flag.String("ddp.focus-cmd", "", "Optional focus control hook command (env: DDP_TEST_FOCUS_CMD)")
	flagPolicyCmd    = flag.String("ddp.policy-cmd", "", "Optional Broker policy control hook command (env: DDP_TEST_POLICY_CMD)")
	flagBrokerCmd    = flag.String("ddp.broker-cmd", "", "Optional Broker trigger/shutdown hook command (env: DDP_TEST_BROKER_CMD)")
	flagProviderCmd  = flag.String("ddp.provider-cmd", "", "Optional external Provider binary/command for black-box Provider tests (env: DDP_TEST_PROVIDER_CMD)")
	flagConsumerCmd  = flag.String("ddp.consumer-cmd", "", "Optional external Consumer binary/command for black-box Consumer tests (env: DDP_TEST_CONSUMER_CMD)")
	flagSlowTimeouts = flag.Bool("ddp.slow-timeouts", false, "Enable >=10s timeout tests (DELIVERY_TIMEOUT 10s, PROVIDER_TIMEOUT 30s) (env: DDP_TEST_SLOW_TIMEOUTS=1)")
)

// LoadSUTConfig resolves black-box SUT settings from flags and environment variables.
func LoadSUTConfig() (*SUTConfig, error) {
	cfg := &SUTConfig{
		EndpointFile: firstNonEmpty(*flagEndpoint, os.Getenv("DDP_ENDPOINT"), os.Getenv("DICTATION_API_HOME")),
		ConsumerSock: firstNonEmpty(*flagConsumerSock, os.Getenv("DDP_CONSUMER_SOCK")),
		ProviderSock: firstNonEmpty(*flagProviderSock, os.Getenv("DDP_PROVIDER_SOCK")),
		FocusCmd:     firstNonEmpty(*flagFocusCmd, os.Getenv("DDP_TEST_FOCUS_CMD")),
		PolicyCmd:    firstNonEmpty(*flagPolicyCmd, os.Getenv("DDP_TEST_POLICY_CMD")),
		BrokerCmd:    firstNonEmpty(*flagBrokerCmd, os.Getenv("DDP_TEST_BROKER_CMD")),
		ProviderCmd:  firstNonEmpty(*flagProviderCmd, os.Getenv("DDP_TEST_PROVIDER_CMD")),
		ConsumerCmd:  firstNonEmpty(*flagConsumerCmd, os.Getenv("DDP_TEST_CONSUMER_CMD")),
		SlowTimeouts: *flagSlowTimeouts || os.Getenv("DDP_TEST_SLOW_TIMEOUTS") == "1",
	}

	if cfg.EndpointFile != "" {
		info, err := os.Stat(cfg.EndpointFile)
		if err != nil {
			return nil, fmt.Errorf("stat endpoint path %q: %w", cfg.EndpointFile, err)
		}
		if info.IsDir() {
			cfg.HomeDir = cfg.EndpointFile
			cfg.EndpointFile = filepath.Join(cfg.EndpointFile, "endpoint.json")
		} else {
			cfg.HomeDir = filepath.Dir(cfg.EndpointFile)
		}
		data, err := os.ReadFile(cfg.EndpointFile)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", cfg.EndpointFile, err)
		}
		var obj map[string]any
		dec := json.NewDecoder(strings.NewReader(string(data)))
		dec.UseNumber()
		if err := dec.Decode(&obj); err != nil {
			return nil, fmt.Errorf("parse %s: %w", cfg.EndpointFile, err)
		}
		if err := ValidateEndpointObject(obj); err != nil {
			return nil, fmt.Errorf("invalid %s: %w", cfg.EndpointFile, err)
		}
		if minor, err := parseUInt32(obj["minor"]); err == nil {
			cfg.BrokerMinor = minor
			cfg.HasBrokerMinor = true
		}
		if obj["transport"] != "unix" {
			return nil, fmt.Errorf("unsupported endpoint transport %v (suite targets AF_UNIX)", obj["transport"])
		}
		if cfg.ConsumerSock == "" {
			if s, ok := obj["consumer"].(string); ok {
				cfg.ConsumerSock = s
			}
		}
		if cfg.ProviderSock == "" {
			if s, ok := obj["provider"].(string); ok {
				cfg.ProviderSock = s
			}
		}
	}

	return cfg, nil
}

// HasBroker reports whether a live Broker endpoint is configured.
func (c *SUTConfig) HasBroker() bool {
	return c.ConsumerSock != "" || c.ProviderSock != ""
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// ExitCodeSkip is the conventional exit code (77) a SUT hook returns to indicate
// an optional sub-action is unsupported by that SUT.
const ExitCodeSkip = 77

// RunHook executes an external SUT hook command via `sh -c` with extra env vars.
// If the hook exits with ExitCodeSkip (77), it calls t.Skipf cleanly.
func RunHook(t *testing.T, hookName, hookCmd string, env map[string]string) {
	t.Helper()
	if hookCmd == "" {
		t.Skipf("requires %s hook", hookName)
	}
	cmd := exec.Command("sh", "-c", hookCmd)
	cmd.Env = append(os.Environ(), flattenEnv(env)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && exitErr.ExitCode() == ExitCodeSkip {
			t.Skipf("%s hook returned exit 77 (unsupported action): %s", hookName, strings.TrimSpace(string(out)))
		}
		t.Fatalf("%s hook failed (%v): %s", hookName, err, strings.TrimSpace(string(out)))
	}
}

func flattenEnv(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k, v := range m {
		out = append(out, k+"="+v)
	}
	return out
}

// FocusSet asks the SUT focus hook to focus the given OS PID (and logical app label).
func (c *SUTConfig) FocusSet(t *testing.T, pid int, appLabel string) {
	t.Helper()
	if c.FocusCmd == "" {
		t.Skip("requires -ddp.focus-cmd / DDP_TEST_FOCUS_CMD to control OS focus")
	}
	RunHook(t, "focus (-ddp.focus-cmd / DDP_TEST_FOCUS_CMD)", c.FocusCmd, map[string]string{
		"DDP_FOCUS_ACTION": "focus",
		"DDP_FOCUS_PID":    strconv.Itoa(pid),
		"DDP_FOCUS_APP":    appLabel,
	})
}

// FocusClear asks the SUT focus hook to move focus to a non-Consumer desktop surface.
func (c *SUTConfig) FocusClear(t *testing.T) {
	t.Helper()
	if c.FocusCmd == "" {
		t.Skip("requires -ddp.focus-cmd / DDP_TEST_FOCUS_CMD to clear OS focus")
	}
	RunHook(t, "focus (-ddp.focus-cmd / DDP_TEST_FOCUS_CMD)", c.FocusCmd, map[string]string{
		"DDP_FOCUS_ACTION": "clear",
		"DDP_FOCUS_PID":    "",
		"DDP_FOCUS_APP":    "",
	})
}

// FocusInternalSwitch simulates switching between two windows of the SAME focused Application Instance.
func (c *SUTConfig) FocusInternalSwitch(t *testing.T, pid int, appLabel string) {
	t.Helper()
	if c.FocusCmd == "" {
		t.Skip("requires -ddp.focus-cmd / DDP_TEST_FOCUS_CMD")
	}
	RunHook(t, "focus (-ddp.focus-cmd / DDP_TEST_FOCUS_CMD)", c.FocusCmd, map[string]string{
		"DDP_FOCUS_ACTION": "internal_switch",
		"DDP_FOCUS_PID":    strconv.Itoa(pid),
		"DDP_FOCUS_APP":    appLabel,
	})
}

// FocusGroupPIDs asks the SUT focus hook to group multiple PIDs into one Application Instance.
func (c *SUTConfig) FocusGroupPIDs(t *testing.T, appLabel string, pids ...int) {
	t.Helper()
	if c.FocusCmd == "" {
		t.Skip("requires -ddp.focus-cmd / DDP_TEST_FOCUS_CMD")
	}
	parts := make([]string, len(pids))
	for i, p := range pids {
		parts[i] = strconv.Itoa(p)
	}
	RunHook(t, "focus (-ddp.focus-cmd / DDP_TEST_FOCUS_CMD)", c.FocusCmd, map[string]string{
		"DDP_FOCUS_ACTION": "group",
		"DDP_FOCUS_APP":    appLabel,
		"DDP_FOCUS_PIDS":   strings.Join(parts, ","),
	})
}

// PolicySet invokes the optional SUT policy hook and registers a reset cleanup.
func (c *SUTConfig) PolicySet(t *testing.T, env map[string]string) {
	t.Helper()
	if c.PolicyCmd == "" {
		t.Skip("requires -ddp.policy-cmd / DDP_TEST_POLICY_CMD to configure Broker policy")
	}
	t.Cleanup(func() {
		cmd := exec.Command("sh", "-c", c.PolicyCmd)
		cmd.Env = append(os.Environ(), "DDP_POLICY_ACTION=reset")
		_ = cmd.Run()
	})
	RunHook(t, "policy (-ddp.policy-cmd / DDP_TEST_POLICY_CMD)", c.PolicyCmd, env)
}

// PolicyReset immediately restores default Broker policy and security levels.
func (c *SUTConfig) PolicyReset(t *testing.T) {
	t.Helper()
	if c.PolicyCmd == "" {
		t.Skip("requires -ddp.policy-cmd / DDP_TEST_POLICY_CMD to configure Broker policy")
	}
	RunHook(t, "policy (-ddp.policy-cmd / DDP_TEST_POLICY_CMD)", c.PolicyCmd, map[string]string{
		"DDP_POLICY_ACTION": "reset",
	})
}

// PolicySetSecurityLevels configures the Broker's ordered security_levels list.
func (c *SUTConfig) PolicySetSecurityLevels(t *testing.T, levels ...string) {
	t.Helper()
	c.PolicySet(t, map[string]string{
		"DDP_POLICY_ACTION": "set_security_levels",
		"DDP_POLICY_VALUE":  strings.Join(levels, ","),
	})
}

// PolicySetProviderSecurity classifies a Provider name to a security level in the Broker.
func (c *SUTConfig) PolicySetProviderSecurity(t *testing.T, providerName, level string) {
	t.Helper()
	c.PolicySet(t, map[string]string{
		"DDP_POLICY_ACTION":   "set_provider_security",
		"DDP_POLICY_PROVIDER": providerName,
		"DDP_POLICY_VALUE":    level,
	})
}

// PolicySetAppSecurity sets (or clears when minSecurity == "") Broker-enforced app_security for pid.
func (c *SUTConfig) PolicySetAppSecurity(t *testing.T, pid int, minSecurity string) {
	t.Helper()
	c.PolicySet(t, map[string]string{
		"DDP_POLICY_ACTION": "set_app_security",
		"DDP_POLICY_PID":    strconv.Itoa(pid),
		"DDP_POLICY_VALUE":  minSecurity,
	})
}

// BrokerAction invokes the optional Broker trigger/shutdown hook.
func (c *SUTConfig) BrokerAction(t *testing.T, action string) {
	t.Helper()
	if c.BrokerCmd == "" {
		t.Skip("requires -ddp.broker-cmd / DDP_TEST_BROKER_CMD")
	}
	RunHook(t, "broker (-ddp.broker-cmd / DDP_TEST_BROKER_CMD)", c.BrokerCmd, map[string]string{
		"DDP_BROKER_ACTION": action,
	})
}

// -----------------------------------------------------------------------------
// Distinct-PID Peer Subprocess Proxy
//
// Because DDP Brokers authenticate peers via kernel credentials (SO_PEERCRED /
// SO_PEERPIDFD) and group processes into Application Instances, two connections
// dialed from the same test process share one PID and one Application Instance.
//
// PeerProc spawns a tiny self-re-exec helper process so each simulated Consumer
// or Provider runs with its own live OS PID, while remaining 100% transparent
// at the raw byte level. Calling Dial() multiple times on the same PeerProc
// opens sibling connections from that same PID (same Application Instance).
// -----------------------------------------------------------------------------

const (
	envProxyListen = "DDP_CONFORMANCE_PROXY_LISTEN"
	envProxyTarget = "DDP_CONFORMANCE_PROXY_TARGET"
)

// MaybeRunProxyHelper is invoked at the start of TestMain. If this process was
// re-exec'd as a transparent distinct-PID proxy, it runs the proxy loop and
// exits without running any tests.
func MaybeRunProxyHelper() {
	listenPath := os.Getenv(envProxyListen)
	targetPath := os.Getenv(envProxyTarget)
	if listenPath == "" || targetPath == "" {
		return
	}
	os.Exit(runProxyHelper(listenPath, targetPath))
}

func runProxyHelper(listenPath, targetPath string) int {
	_ = os.Remove(listenPath)
	ln, err := net.Listen("unix", listenPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "proxy listen %s: %v\n", listenPath, err)
		return 2
	}
	_ = os.Chmod(listenPath, 0600)

	var (
		mu      sync.Mutex
		closing bool
		conns   = map[net.Conn]struct{}{}
	)
	track := func(c net.Conn) bool {
		mu.Lock()
		defer mu.Unlock()
		if closing {
			_ = c.Close()
			return false
		}
		conns[c] = struct{}{}
		return true
	}
	untrack := func(c net.Conn) {
		mu.Lock()
		delete(conns, c)
		mu.Unlock()
	}
	closeAll := func() {
		mu.Lock()
		closing = true
		_ = ln.Close()
		for c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
	}

	// Signal readiness and OS PID to parent.
	fmt.Fprintf(os.Stdout, "READY %d\n", os.Getpid())

	// Exit immediately when parent closes stdin pipe (or crashes).
	go func() {
		_, _ = io.Copy(io.Discard, os.Stdin)
		closeAll()
	}()

	var wg sync.WaitGroup
	for {
		client, err := ln.Accept()
		if err != nil {
			break
		}
		wg.Add(1)
		go func(local *net.UnixConn) {
			defer wg.Done()
			if !track(local) {
				return
			}
			defer func() {
				untrack(local)
				_ = local.Close()
			}()

			remoteRaw, err := net.DialTimeout("unix", targetPath, 3*time.Second)
			if err != nil {
				_, _ = fmt.Fprintf(local, "ERR %s\n", err.Error())
				return
			}
			remote := remoteRaw.(*net.UnixConn)
			if !track(remote) {
				return
			}
			defer func() {
				untrack(remote)
				_ = remote.Close()
			}()

			if _, err := local.Write([]byte("OK\n")); err != nil {
				return
			}

			var pipeWG sync.WaitGroup
			pipeWG.Add(2)
			// Broker -> parent: propagate CloseWrite so parent reads final frames before EOF.
			go func() {
				defer pipeWG.Done()
				_, _ = io.Copy(local, remote)
				_ = local.CloseWrite()
			}()
			// Parent -> broker: when parent closes local, close remote immediately so
			// the Broker observes peer disconnect without waiting for half-close.
			go func() {
				defer pipeWG.Done()
				_, _ = io.Copy(remote, local)
				_ = remote.Close()
			}()
			pipeWG.Wait()
		}(client.(*net.UnixConn))
	}

	wg.Wait()
	_ = os.Remove(listenPath)
	return 0
}

// PeerProc represents one live OS process capable of opening one or more raw
// Unix connections to a target Broker socket under its own kernel-verified PID.
type PeerProc struct {
	PID        int
	listenSock string
	cmd        *exec.Cmd
	stdin      io.WriteCloser
	closed     bool
	mu         sync.Mutex
}

// StartPeerProc launches a distinct-PID helper process targeting targetSock.
func StartPeerProc(t *testing.T, targetSock string) *PeerProc {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("resolve test executable: %v", err)
	}
	// Keep socket path short to stay well within Unix sun_path limit (104/108 bytes).
	dir, err := os.MkdirTemp("", "ddp-p-")
	if err != nil {
		t.Fatalf("create proxy temp dir: %v", err)
	}
	listenSock := filepath.Join(dir, "p.sock")

	cmd := exec.Command(exe)
	cmd.Env = append(os.Environ(),
		envProxyListen+"="+listenSock,
		envProxyTarget+"="+targetSock,
	)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		_ = os.RemoveAll(dir)
		t.Fatalf("proxy stdin pipe: %v", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		_ = os.RemoveAll(dir)
		t.Fatalf("proxy stdout pipe: %v", err)
	}
	var stderr strings.Builder
	cmd.Stderr = &stderr

	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		_ = os.RemoveAll(dir)
		t.Fatalf("start proxy helper: %v", err)
	}

	type readyRes struct {
		line string
		err  error
	}
	ch := make(chan readyRes, 1)
	go func() {
		br := bufio.NewReader(stdout)
		line, err := br.ReadString('\n')
		ch <- readyRes{line: line, err: err}
	}()

	var pid int
	select {
	case res := <-ch:
		if res.err != nil {
			_ = stdin.Close()
			_ = cmd.Wait()
			_ = os.RemoveAll(dir)
			t.Fatalf("proxy helper failed before ready (%v): %s", res.err, stderr.String())
		}
		fields := strings.Fields(res.line)
		if len(fields) != 2 || fields[0] != "READY" {
			_ = stdin.Close()
			_ = cmd.Wait()
			_ = os.RemoveAll(dir)
			t.Fatalf("unexpected proxy banner %q", res.line)
		}
		pid, err = strconv.Atoi(fields[1])
		if err != nil {
			_ = stdin.Close()
			_ = cmd.Wait()
			_ = os.RemoveAll(dir)
			t.Fatalf("invalid proxy pid %q: %v", fields[1], err)
		}
	case <-time.After(5 * time.Second):
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		_ = os.RemoveAll(dir)
		t.Fatalf("timed out waiting for proxy helper startup (stderr=%s)", stderr.String())
	}

	p := &PeerProc{
		PID:        pid,
		listenSock: listenSock,
		cmd:        cmd,
		stdin:      stdin,
	}
	t.Cleanup(func() {
		p.Close()
		_ = os.RemoveAll(dir)
	})
	return p
}

// Dial opens a new raw Unix connection to the Broker from this PeerProc's PID.
func (p *PeerProc) Dial(t *testing.T) *Conn {
	t.Helper()
	raw, err := net.DialTimeout("unix", p.listenSock, 3*time.Second)
	if err != nil {
		t.Fatalf("dial proxy socket %s: %v", p.listenSock, err)
	}
	br := bufio.NewReaderSize(raw, 64*1024)
	_ = raw.SetReadDeadline(time.Now().Add(3 * time.Second))
	statusLine, err := br.ReadString('\n')
	_ = raw.SetReadDeadline(time.Time{})
	if err != nil {
		_ = raw.Close()
		t.Fatalf("read proxy dial status: %v", err)
	}
	if strings.TrimSpace(statusLine) != "OK" {
		_ = raw.Close()
		t.Fatalf("proxy failed dialing target broker socket: %s", strings.TrimSpace(statusLine))
	}
	c := &Conn{raw: raw, r: br}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// Close terminates the PeerProc and closes all of its Broker connections.
func (p *PeerProc) Close() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	p.mu.Unlock()

	_ = p.stdin.Close()
	done := make(chan error, 1)
	go func() { done <- p.cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		_ = p.cmd.Process.Kill()
		<-done
	}
}

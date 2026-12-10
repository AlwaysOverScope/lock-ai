package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/lock-ai/lock-ai/pkg/control"
	"github.com/lock-ai/lock-ai/pkg/policy"
	"github.com/lock-ai/lock-ai/pkg/protocol"
	"github.com/lock-ai/lock-ai/pkg/requests"
	"github.com/lock-ai/lock-ai/pkg/runtime"
	"github.com/lock-ai/lock-ai/pkg/session"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "lockai: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		printUsage()
		return nil
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch args[0] {
	case "daemon", "serve":
		return runDaemon(ctx, args[1:])
	case "health":
		return runHealth(ctx, args[1:])
	case "metrics":
		return runMetrics(ctx, args[1:])
	case "watch":
		return runWatch(ctx, args[1:])
	case "sandbox", "sb":
		return runSandbox(ctx, args[1:])
	case "session", "sess":
		return runSession(ctx, args[1:])
	case "attach":
		return runAttach(ctx, args[1:])
	case "policy":
		return runPolicy(ctx, args[1:])
	case "requests", "req":
		return runRequests(ctx, args[1:])
	case "plugins", "plugin":
		return runPlugins(ctx, args[1:])
	case "bus":
		return runBus(ctx, args[1:])
	case "outputs":
		return runOutputs(ctx, args[1:])
	case "diff":
		return runDiff(ctx, args[1:])
	case "up":
		return runUp(ctx, args[1:])
	case "down":
		return runDown(ctx, args[1:])
	case "doctor":
		return runDoctor(ctx, args[1:])
	case "audit":
		return runAudit(ctx, args[1:])
	case "demo":
		return runDemo(ctx)
	default:
		return fmt.Errorf("unknown command %q (run 'lockai help')", args[0])
	}
}

func printJSON(v any) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		fmt.Printf("%+v\n", v)
		return
	}
	fmt.Println(string(b))
}

func runDaemon(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("daemon", flag.ContinueOnError)
	listen := fs.String("listen", "127.0.0.1:7700", "HTTP listen address")
	stateDir := fs.String("state-dir", "./.lockai-state", "state directory for workspaces, sockets, exports")
	policyPath := fs.String("policy", "", "optional default startup policy file (.yaml or .json)")
	driver := fs.String("driver", "auto", "default runtime driver: auto|bwrap|firecracker|qemu")
	pluginDir := fs.String("plugin-dir", "", "optional directory of plugin manifests to auto-load")
	lockctlBin := fs.String("lockctl", "", "path to static lockctl binary")
	shimBin := fs.String("shim", "", "path to Rust locksh-shim binary")
	enableProxy := fs.Bool("proxy", true, "enable host credential-masking egress proxy per sandbox")
	allowUnauth := fs.Bool("allow-unauthenticated", false, "disable automatic API token generation on loopback (unsafe; local dev only)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	defPolicy := policy.DefaultPolicy()
	if *policyPath != "" {
		p, err := policy.LoadPolicyFile(*policyPath)
		if err != nil {
			return fmt.Errorf("load policy %s: %w", *policyPath, err)
		}
		defPolicy = p
	}

	absState, err := filepath.Abs(*stateDir)
	if err != nil {
		return err
	}

	apiToken, tokenFile, err := resolveDaemonAPIToken(*listen, absState, *allowUnauth)
	if err != nil {
		return err
	}

	orch, err := control.NewOrchestrator(control.DaemonConfig{
		StateDir:      absState,
		ExportDir:     filepath.Join(absState, "exports"),
		LockctlBinary: *lockctlBin,
		ShimBinary:    *shimBin,
		DefaultDriver: runtime.DriverKind(*driver),
		DefaultPolicy: defPolicy,
		PluginDir:     *pluginDir,
		ListenAddr:    *listen,
		EnableProxy:   *enableProxy,
		AuditLogPath:  filepath.Join(absState, "audit.jsonl"),
		APIToken:      apiToken,
	})
	if err != nil {
		return err
	}
	defer orch.Close()

	srv := control.NewServer(orch)
	h := orch.Health()
	fmt.Printf("lock-ai control plane listening on http://%s\n", *listen)
	fmt.Printf("  Web Prompt Console: http://%s/\n", *listen)
	fmt.Printf("  State dir:          %s\n", absState)
	if tokenFile != "" {
		fmt.Printf("  API token (0600):   %s\n", tokenFile)
	} else if apiToken != "" {
		fmt.Printf("  API auth:           enabled (LOCKAI_API_TOKEN)\n")
	} else {
		fmt.Printf("  API auth:           DISABLED (--allow-unauthenticated on loopback)\n")
	}
	fmt.Printf("  lockctl binary:     %s\n", h.Lockctl)
	fmt.Printf("  Rust locksh-shim:   %s\n", h.Shim)
	fmt.Printf("  Landlock LSM:       available=%v abi=%d\n", h.Landlock.Available, h.Landlock.ABI)
	return srv.ListenAndServe(ctx, *listen)
}

func isLoopbackListenAddr(listenAddr string) bool {
	trimmed := strings.TrimSpace(listenAddr)
	if trimmed == "" {
		return true
	}
	host := trimmed
	if h, _, err := net.SplitHostPort(trimmed); err == nil {
		host = h
	}
	host = strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	switch host {
	case "127.0.0.1", "localhost", "::1":
		return true
	default:
		return false
	}
}

func resolveDaemonAPIToken(listenAddr, stateDir string, allowUnauthenticated bool) (token string, tokenPath string, err error) {
	if envTok := strings.TrimSpace(os.Getenv("LOCKAI_API_TOKEN")); envTok != "" {
		return envTok, "", nil
	}
	if !isLoopbackListenAddr(listenAddr) {
		return "", "", fmt.Errorf("refusing to listen on non-loopback address %q without LOCKAI_API_TOKEN", listenAddr)
	}
	if allowUnauthenticated {
		return "", "", nil
	}

	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return "", "", fmt.Errorf("create state dir %q: %w", stateDir, err)
	}
	path := filepath.Join(stateDir, "api.token")
	if raw, readErr := os.ReadFile(path); readErr == nil {
		if existing := strings.TrimSpace(string(raw)); existing != "" {
			_ = os.Chmod(path, 0o600)
			return existing, path, nil
		}
	} else if !errors.Is(readErr, os.ErrNotExist) {
		return "", "", fmt.Errorf("read %q: %w", path, readErr)
	}

	var buf [32]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", "", fmt.Errorf("generate API token: %w", err)
	}
	generated := hex.EncodeToString(buf[:])
	if err := os.WriteFile(path, []byte(generated+"\n"), 0o600); err != nil {
		return "", "", fmt.Errorf("persist API token to %q: %w", path, err)
	}
	return generated, path, nil
}

func runHealth(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("health", flag.ContinueOnError)
	addr := fs.String("addr", "", "control plane URL")
	if err := fs.Parse(args); err != nil {
		return err
	}
	c := control.NewClient(*addr)
	h, err := c.Health(ctx)
	if err != nil {
		return err
	}
	printJSON(h)
	return nil
}

func runSandbox(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: lockai sandbox <create|list|get|checkpoint|restore|reset|destroy> [flags]")
	}
	sub := args[0]
	switch sub {
	case "create":
		fs := flag.NewFlagSet("sandbox create", flag.ContinueOnError)
		addr := fs.String("addr", "", "control plane URL")
		name := fs.String("name", "", "sandbox name")
		driver := fs.String("driver", "", "runtime driver: auto|bwrap|firecracker|qemu")
		seed := fs.String("seed", "", "optional host project directory to seed ephemeral workspace")
		polPath := fs.String("policy", "", "optional YAML/JSON policy file")
		landlock := fs.Bool("landlock", false, "enable Landlock LSM confinement inside locksh-shim")
		seccomp := fs.Bool("seccomp", true, "require seccomp-bpf confinement inside locksh-shim (fail-closed if shim missing)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		var seedAbs string
		if *seed != "" {
			var err error
			seedAbs, err = filepath.Abs(*seed)
			if err != nil {
				return err
			}
		}
		var polAbs string
		if *polPath != "" {
			var err error
			polAbs, err = filepath.Abs(*polPath)
			if err != nil {
				return err
			}
		}
		c := control.NewClient(*addr)
		sb, err := c.CreateSandbox(ctx, control.CreateSandboxRequest{
			Name:        *name,
			Driver:      runtime.DriverKind(*driver),
			SeedDir:     seedAbs,
			PolicyPath:  polAbs,
			UseLandlock: *landlock,
			UseSeccomp:  *seccomp,
		})
		if err != nil {
			return err
		}
		printJSON(sb)
		return nil

	case "list", "ls":
		fs := flag.NewFlagSet("sandbox list", flag.ContinueOnError)
		addr := fs.String("addr", "", "control plane URL")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		c := control.NewClient(*addr)
		list, err := c.ListSandboxes(ctx)
		if err != nil {
			return err
		}
		printJSON(list)
		return nil

	case "get":
		fs := flag.NewFlagSet("sandbox get", flag.ContinueOnError)
		addr := fs.String("addr", "", "control plane URL")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() < 1 {
			return errors.New("usage: lockai sandbox get <sandbox-id>")
		}
		c := control.NewClient(*addr)
		sb, err := c.GetSandbox(ctx, fs.Arg(0))
		if err != nil {
			return err
		}
		printJSON(sb)
		return nil

	case "checkpoint":
		fs := flag.NewFlagSet("sandbox checkpoint", flag.ContinueOnError)
		addr := fs.String("addr", "", "control plane URL")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() < 1 {
			return errors.New("usage: lockai sandbox checkpoint <sandbox-id> [name]")
		}
		name := ""
		if fs.NArg() >= 2 {
			name = fs.Arg(1)
		}
		c := control.NewClient(*addr)
		ckpt, err := c.CheckpointSandbox(ctx, fs.Arg(0), name)
		if err != nil {
			return err
		}
		fmt.Printf("checkpoint created: %s\n", ckpt)
		return nil

	case "restore":
		fs := flag.NewFlagSet("sandbox restore", flag.ContinueOnError)
		addr := fs.String("addr", "", "control plane URL")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() < 2 {
			return errors.New("usage: lockai sandbox restore <sandbox-id> <checkpoint-name>")
		}
		c := control.NewClient(*addr)
		if err := c.RestoreSandbox(ctx, fs.Arg(0), fs.Arg(1)); err != nil {
			return err
		}
		fmt.Printf("sandbox %s restored to checkpoint %s\n", fs.Arg(0), fs.Arg(1))
		return nil

	case "reset":
		fs := flag.NewFlagSet("sandbox reset", flag.ContinueOnError)
		addr := fs.String("addr", "", "control plane URL")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() < 1 {
			return errors.New("usage: lockai sandbox reset <sandbox-id>")
		}
		c := control.NewClient(*addr)
		if err := c.ResetSandbox(ctx, fs.Arg(0)); err != nil {
			return err
		}
		fmt.Printf("sandbox %s reset to clean seed\n", fs.Arg(0))
		return nil

	case "destroy", "rm":
		fs := flag.NewFlagSet("sandbox destroy", flag.ContinueOnError)
		addr := fs.String("addr", "", "control plane URL")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() < 1 {
			return errors.New("usage: lockai sandbox destroy <sandbox-id>")
		}
		c := control.NewClient(*addr)
		if err := c.DestroySandbox(ctx, fs.Arg(0)); err != nil {
			return err
		}
		fmt.Printf("sandbox %s destroyed\n", fs.Arg(0))
		return nil

	default:
		return fmt.Errorf("unknown sandbox action %q", sub)
	}
}

func runSession(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: lockai session <spawn|list|send|stop> [flags]")
	}
	sub := args[0]
	switch sub {
	case "spawn":
		fs := flag.NewFlagSet("session spawn", flag.ContinueOnError)
		addr := fs.String("addr", "", "control plane URL")
		sbID := fs.String("sandbox", "", "sandbox ID or name")
		name := fs.String("name", "", "session / agent name")
		role := fs.String("role", "", "session role (e.g. coder, reviewer, planner)")
		cols := fs.Uint("cols", 120, "terminal columns")
		rows := fs.Uint("rows", 36, "terminal rows")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *sbID == "" {
			return errors.New("--sandbox is required")
		}
		cmd := fs.Args()
		if len(cmd) == 0 {
			cmd = []string{"/bin/sh"}
		}
		c := control.NewClient(*addr)
		info, err := c.SpawnSession(ctx, *sbID, control.SpawnSessionRequest{
			Name: *name,
			Role: *role,
			Cmd:  cmd,
			Cols: uint16(*cols),
			Rows: uint16(*rows),
		})
		if err != nil {
			return err
		}
		printJSON(info)
		return nil

	case "list", "ls":
		fs := flag.NewFlagSet("session list", flag.ContinueOnError)
		addr := fs.String("addr", "", "control plane URL")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() < 1 {
			return errors.New("usage: lockai session list <sandbox-id>")
		}
		c := control.NewClient(*addr)
		list, err := c.ListSessions(ctx, fs.Arg(0))
		if err != nil {
			return err
		}
		printJSON(list)
		return nil

	case "send":
		fs := flag.NewFlagSet("session send", flag.ContinueOnError)
		addr := fs.String("addr", "", "control plane URL")
		noNL := fs.Bool("no-newline", false, "do not append newline")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() < 2 {
			return errors.New("usage: lockai session send <sandbox>/<session> <text...>")
		}
		sbID, sess, ok := strings.Cut(fs.Arg(0), "/")
		if !ok {
			return errors.New("target must be <sandbox>/<session>")
		}
		text := strings.Join(fs.Args()[1:], " ")
		if !*noNL {
			text += "\n"
		}
		c := control.NewClient(*addr)
		return c.SendInput(ctx, sbID, sess, []byte(text))

	case "stop":
		fs := flag.NewFlagSet("session stop", flag.ContinueOnError)
		addr := fs.String("addr", "", "control plane URL")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() < 1 {
			return errors.New("usage: lockai session stop <sandbox>/<session>")
		}
		sbID, sess, ok := strings.Cut(fs.Arg(0), "/")
		if !ok {
			return errors.New("target must be <sandbox>/<session>")
		}
		c := control.NewClient(*addr)
		return c.StopSession(ctx, sbID, sess)

	default:
		return fmt.Errorf("unknown session action %q", sub)
	}
}

func runAttach(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("attach", flag.ContinueOnError)
	addr := fs.String("addr", "", "control plane URL")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return errors.New("usage: lockai attach <sandbox>/<session>")
	}
	sbID, sess, ok := strings.Cut(fs.Arg(0), "/")
	if !ok {
		return errors.New("target must be <sandbox>/<session>")
	}

	c := control.NewClient(*addr)
	fmt.Fprintf(os.Stderr, "[lockai] attached to %s/%s (press Ctrl-] to detach)\r\n", sbID, sess)

	restore, err := session.MakeRaw(int(os.Stdin.Fd()))
	if err == nil {
		defer restore()
	}

	attachCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	// Forward keystrokes to remote PTY; Ctrl-] (0x1d) detaches cleanly.
	go func() {
		buf := make([]byte, 256)
		for {
			n, rerr := os.Stdin.Read(buf)
			if n > 0 {
				chunk := buf[:n]
				for i, b := range chunk {
					if b == 0x1d { // Ctrl-]
						if i > 0 {
							_ = c.SendInput(attachCtx, sbID, sess, chunk[:i])
						}
						cancel()
						return
					}
				}
				if serr := c.SendInput(attachCtx, sbID, sess, chunk); serr != nil {
					cancel()
					return
				}
			}
			if rerr != nil {
				cancel()
				return
			}
		}
	}()

	err = c.StreamSession(attachCtx, sbID, sess, func(chunk []byte) {
		_, _ = os.Stdout.Write(chunk)
	})
	if errors.Is(err, context.Canceled) {
		fmt.Fprintf(os.Stderr, "\r\n[lockai] detached from %s/%s\r\n", sbID, sess)
		return nil
	}
	return err
}

func runPolicy(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: lockai policy <show|apply|allow-domain|allow-cap|allow-git-push|revoke> [flags]")
	}
	sub := args[0]
	switch sub {
	case "show":
		fs := flag.NewFlagSet("policy show", flag.ContinueOnError)
		addr := fs.String("addr", "", "control plane URL")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() < 1 {
			return errors.New("usage: lockai policy show <sandbox-id>")
		}
		c := control.NewClient(*addr)
		pv, err := c.GetPolicy(ctx, fs.Arg(0))
		if err != nil {
			return err
		}
		printJSON(pv)
		return nil

	case "apply":
		fs := flag.NewFlagSet("policy apply", flag.ContinueOnError)
		addr := fs.String("addr", "", "control plane URL")
		force := fs.Bool("force-critical", false, "override Policy Prover critical risk block")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() < 2 {
			return errors.New("usage: lockai policy apply [--force-critical] <sandbox-id> <policy-file>")
		}
		raw, err := os.ReadFile(fs.Arg(1))
		if err != nil {
			return err
		}
		c := control.NewClient(*addr)
		res, err := c.UpdatePolicy(ctx, fs.Arg(0), control.UpdatePolicyRequest{
			PolicyRaw:     string(raw),
			Actor:         "cli",
			ForceCritical: *force,
		})
		if err != nil {
			return err
		}
		printJSON(res)
		return nil

	case "allow-domain":
		fs := flag.NewFlagSet("policy allow-domain", flag.ContinueOnError)
		addr := fs.String("addr", "", "control plane URL")
		methods := fs.String("methods", "GET", "comma-separated HTTP methods")
		ttl := fs.Int("ttl", 600, "grant TTL in seconds (0 = until revoked)")
		sess := fs.String("session", "", "optional session scope")
		reason := fs.String("reason", "operator live grant", "audit reason")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() < 2 {
			return errors.New("usage: lockai policy allow-domain [--methods GET] [--ttl 600] <sandbox-id> <domain>")
		}
		c := control.NewClient(*addr)
		g, err := c.AddGrant(ctx, fs.Arg(0), control.AddGrantRequest{
			Kind:       policy.GrantKindDomain,
			Target:     fs.Arg(1),
			Methods:    splitCSV(*methods),
			TTLSeconds: *ttl,
			SessionID:  *sess,
			Actor:      "cli",
			Reason:     *reason,
		})
		if err != nil {
			return err
		}
		printJSON(g)
		return nil

	case "allow-cap":
		fs := flag.NewFlagSet("policy allow-cap", flag.ContinueOnError)
		addr := fs.String("addr", "", "control plane URL")
		ttl := fs.Int("ttl", 600, "grant TTL in seconds")
		sess := fs.String("session", "", "optional session scope")
		reason := fs.String("reason", "operator live grant", "audit reason")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() < 2 {
			return errors.New("usage: lockai policy allow-cap [--ttl 600] <sandbox-id> <capability>")
		}
		c := control.NewClient(*addr)
		g, err := c.AddGrant(ctx, fs.Arg(0), control.AddGrantRequest{
			Kind:       policy.GrantKindCapability,
			Target:     fs.Arg(1),
			TTLSeconds: *ttl,
			SessionID:  *sess,
			Actor:      "cli",
			Reason:     *reason,
		})
		if err != nil {
			return err
		}
		printJSON(g)
		return nil

	case "allow-git-push":
		fs := flag.NewFlagSet("policy allow-git-push", flag.ContinueOnError)
		addr := fs.String("addr", "", "control plane URL")
		ttl := fs.Int("ttl", 600, "grant TTL in seconds")
		reason := fs.String("reason", "operator live git push grant", "audit reason")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() < 2 {
			return errors.New("usage: lockai policy allow-git-push [--ttl 600] <sandbox-id> <branch-or-remote:branch>")
		}
		c := control.NewClient(*addr)
		g, err := c.AddGrant(ctx, fs.Arg(0), control.AddGrantRequest{
			Kind:       policy.GrantKindGitPush,
			Target:     fs.Arg(1),
			TTLSeconds: *ttl,
			Actor:      "cli",
			Reason:     *reason,
		})
		if err != nil {
			return err
		}
		printJSON(g)
		return nil

	case "revoke":
		fs := flag.NewFlagSet("policy revoke", flag.ContinueOnError)
		addr := fs.String("addr", "", "control plane URL")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() < 2 {
			return errors.New("usage: lockai policy revoke <sandbox-id> <grant-id>")
		}
		c := control.NewClient(*addr)
		if err := c.RevokeGrant(ctx, fs.Arg(0), fs.Arg(1)); err != nil {
			return err
		}
		fmt.Printf("grant %s revoked\n", fs.Arg(1))
		return nil

	default:
		return fmt.Errorf("unknown policy action %q", sub)
	}
}

func runRequests(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: lockai requests <list|approve|deny|fulfill> [flags]")
	}
	sub := args[0]
	switch sub {
	case "list", "ls":
		fs := flag.NewFlagSet("requests list", flag.ContinueOnError)
		addr := fs.String("addr", "", "control plane URL")
		status := fs.String("status", "", "filter by status: pending|approved|denied|fulfilled")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() < 1 {
			return errors.New("usage: lockai requests list <sandbox-id>")
		}
		c := control.NewClient(*addr)
		list, err := c.ListRequests(ctx, fs.Arg(0), requests.RequestStatus(*status))
		if err != nil {
			return err
		}
		printJSON(list)
		return nil

	case "approve", "deny", "fulfill":
		fs := flag.NewFlagSet("requests "+sub, flag.ContinueOnError)
		addr := fs.String("addr", "", "control plane URL")
		note := fs.String("note", "", "decision note")
		ttl := fs.Int("ttl", 0, "override TTL in seconds (approve only)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() < 2 {
			return fmt.Errorf("usage: lockai requests %s <sandbox-id> <request-id>", sub)
		}
		c := control.NewClient(*addr)
		dec := control.RequestDecisionRequest{Actor: "cli", Note: *note, TTLSeconds: *ttl}
		var (
			res *requests.AgentRequest
			err error
		)
		switch sub {
		case "approve":
			res, err = c.ApproveRequest(ctx, fs.Arg(0), fs.Arg(1), dec)
		case "deny":
			res, err = c.DenyRequest(ctx, fs.Arg(0), fs.Arg(1), dec)
		case "fulfill":
			res, err = c.FulfillRequest(ctx, fs.Arg(0), fs.Arg(1), dec)
		}
		if err != nil {
			return err
		}
		printJSON(res)
		return nil

	default:
		return fmt.Errorf("unknown requests action %q", sub)
	}
}

func runPlugins(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: lockai plugins <list|register|unregister> [flags]")
	}
	sub := args[0]
	switch sub {
	case "list", "ls":
		fs := flag.NewFlagSet("plugins list", flag.ContinueOnError)
		addr := fs.String("addr", "", "control plane URL")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		c := control.NewClient(*addr)
		list, err := c.ListPlugins(ctx)
		if err != nil {
			return err
		}
		printJSON(list)
		return nil

	case "register":
		fs := flag.NewFlagSet("plugins register", flag.ContinueOnError)
		addr := fs.String("addr", "", "control plane URL")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() < 1 {
			return errors.New("usage: lockai plugins register <manifest.json>")
		}
		raw, err := os.ReadFile(fs.Arg(0))
		if err != nil {
			return err
		}
		var m requests.PluginManifest
		if err := json.Unmarshal(raw, &m); err != nil {
			return fmt.Errorf("parse plugin manifest: %w", err)
		}
		c := control.NewClient(*addr)
		reg, err := c.RegisterPlugin(ctx, m)
		if err != nil {
			return err
		}
		printJSON(reg)
		return nil

	case "unregister", "rm":
		fs := flag.NewFlagSet("plugins unregister", flag.ContinueOnError)
		addr := fs.String("addr", "", "control plane URL")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() < 1 {
			return errors.New("usage: lockai plugins unregister <plugin-id>")
		}
		c := control.NewClient(*addr)
		if err := c.UnregisterPlugin(ctx, fs.Arg(0)); err != nil {
			return err
		}
		fmt.Printf("plugin %s unregistered\n", fs.Arg(0))
		return nil

	default:
		return fmt.Errorf("unknown plugins action %q", sub)
	}
}

func runBus(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("bus", flag.ContinueOnError)
	addr := fs.String("addr", "", "control plane URL")
	channel := fs.String("channel", "", "channel filter")
	limit := fs.Int("limit", 50, "max messages")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return errors.New("usage: lockai bus <sandbox-id>")
	}
	c := control.NewClient(*addr)
	res, err := c.BusMessages(ctx, fs.Arg(0), *channel, 0, *limit)
	if err != nil {
		return err
	}
	printJSON(res)
	return nil
}

func runOutputs(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("outputs", flag.ContinueOnError)
	addr := fs.String("addr", "", "control plane URL")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return errors.New("usage: lockai outputs <sandbox-id>")
	}
	c := control.NewClient(*addr)
	out, err := c.EmittedOutputs(ctx, fs.Arg(0))
	if err != nil {
		return err
	}
	printJSON(out)
	return nil
}

func runDiff(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	addr := fs.String("addr", "", "control plane URL")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return errors.New("usage: lockai diff <sandbox-id>")
	}
	c := control.NewClient(*addr)
	changes, err := c.DiffSandbox(ctx, fs.Arg(0))
	if err != nil {
		return err
	}
	printJSON(map[string]any{
		"sandbox_id": fs.Arg(0),
		"changes":    changes,
	})
	return nil
}

type projectManifest struct {
	Sandbox  control.CreateSandboxRequest  `json:"sandbox"`
	Sessions []control.SpawnSessionRequest `json:"sessions"`
	Plugins  []string                      `json:"plugins"`
}

func runUp(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("up", flag.ContinueOnError)
	addr := fs.String("addr", "", "control plane URL")
	if err := fs.Parse(args); err != nil {
		return err
	}
	manifestPath := "configs/project-team.yaml"
	if fs.NArg() >= 1 {
		manifestPath = fs.Arg(0)
	}
	absManifest, err := filepath.Abs(manifestPath)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(absManifest)
	if err != nil {
		return fmt.Errorf("read manifest %s: %w", manifestPath, err)
	}
	jsonBytes, err := policy.YAMLToJSON(raw)
	if err != nil {
		return fmt.Errorf("parse manifest %s: %w", manifestPath, err)
	}
	var m projectManifest
	if err := json.Unmarshal(jsonBytes, &m); err != nil {
		return fmt.Errorf("decode manifest %s: %w", manifestPath, err)
	}

	// Resolve relative paths cleanly against current working directory.
	if m.Sandbox.SeedDir != "" {
		if abs, err := filepath.Abs(m.Sandbox.SeedDir); err == nil {
			m.Sandbox.SeedDir = abs
		}
	}
	if m.Sandbox.PolicyPath != "" {
		if abs, err := filepath.Abs(m.Sandbox.PolicyPath); err == nil {
			m.Sandbox.PolicyPath = abs
		}
	}
	if len(m.Sessions) > 0 && len(m.Sandbox.Sessions) == 0 {
		m.Sandbox.Sessions = m.Sessions
	}

	c := control.NewClient(*addr)
	for _, pPath := range m.Plugins {
		if strings.TrimSpace(pPath) == "" {
			continue
		}
		pBytes, err := os.ReadFile(pPath)
		if err != nil {
			return fmt.Errorf("read plugin manifest %s: %w", pPath, err)
		}
		var pm requests.PluginManifest
		if err := json.Unmarshal(pBytes, &pm); err != nil {
			return fmt.Errorf("parse plugin manifest %s: %w", pPath, err)
		}
		if _, err := c.RegisterPlugin(ctx, pm); err != nil {
			return fmt.Errorf("register plugin %s: %w", pPath, err)
		}
		fmt.Printf("registered plugin: %s (%s)\n", pm.ID, pm.Endpoint)
	}

	sb, err := c.CreateSandbox(ctx, m.Sandbox)
	if err != nil {
		return err
	}
	fmt.Printf("sandbox ready: %s (driver=%s, boot=%dms)\n", sb.ID, sb.Driver, sb.BootDurationMs)
	fmt.Printf("  web prompt console: %s/\n", c.BaseURL)
	for _, s := range sb.Sessions {
		fmt.Printf("  session %-10s role=%-10s attach: lockai attach %s/%s\n", s.Name, s.Role, sb.ID, s.Name)
	}
	return nil
}

func runDown(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("down", flag.ContinueOnError)
	addr := fs.String("addr", "", "control plane URL")
	fileFlag := fs.String("f", "", "optional manifest file (.yaml, .yml, or .json)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	var (
		target     string
		asManifest bool
	)

	if strings.TrimSpace(*fileFlag) != "" {
		target = strings.TrimSpace(*fileFlag)
		asManifest = true
	} else if fs.NArg() == 0 {
		target = "configs/project-team.yaml"
		asManifest = true
	} else {
		target = strings.TrimSpace(fs.Arg(0))
		asManifest = isExistingManifestFile(target)
	}

	c := control.NewClient(*addr)

	if asManifest {
		absManifest, err := filepath.Abs(target)
		if err != nil {
			return err
		}
		raw, err := os.ReadFile(absManifest)
		if err != nil {
			return fmt.Errorf("read manifest %s: %w", target, err)
		}
		jsonBytes, err := policy.YAMLToJSON(raw)
		if err != nil {
			return fmt.Errorf("parse manifest %s: %w", target, err)
		}
		var m projectManifest
		if err := json.Unmarshal(jsonBytes, &m); err != nil {
			return fmt.Errorf("decode manifest %s: %w", target, err)
		}
		name := strings.TrimSpace(m.Sandbox.Name)
		if name == "" {
			return fmt.Errorf("manifest %s has empty sandbox.name", target)
		}
		if err := c.DestroySandbox(ctx, name); err != nil {
			return err
		}
		fmt.Printf("sandbox %s destroyed (from %s)\n", name, target)
		return nil
	}

	if target == "" {
		return errors.New("usage: lockai down [manifest.yaml|json | sandbox-id]")
	}
	if err := c.DestroySandbox(ctx, target); err != nil {
		return err
	}
	fmt.Printf("sandbox %s destroyed\n", target)
	return nil
}

func isExistingManifestFile(path string) bool {
	ext := strings.ToLower(filepath.Ext(strings.TrimSpace(path)))
	if ext != ".yaml" && ext != ".yml" && ext != ".json" {
		return false
	}
	st, err := os.Stat(path)
	return err == nil && !st.IsDir()
}

type doctorCheck struct {
	OK     bool   `json:"ok"`
	Path   string `json:"path,omitempty"`
	Detail string `json:"detail"`
	Hint   string `json:"hint,omitempty"`
}

type doctorLandlock struct {
	Available bool   `json:"available"`
	ABI       int    `json:"abi"`
	Detail    string `json:"detail"`
}

type doctorShimCheck struct {
	Available   bool   `json:"available"`
	Path        string `json:"path,omitempty"`
	LandlockABI *int   `json:"landlock_abi,omitempty"`
	Seccomp     *bool  `json:"seccomp,omitempty"`
	NoNewPrivs  *bool  `json:"no_new_privs,omitempty"`
	Arch        string `json:"arch,omitempty"`
	Detail      string `json:"detail"`
	Hint        string `json:"hint,omitempty"`
}

type doctorGuestdCheck struct {
	Available   bool    `json:"available"`
	Path        string  `json:"path,omitempty"`
	Vsock       *bool   `json:"vsock,omitempty"`
	Port        *uint32 `json:"port,omitempty"`
	ShimPresent *bool   `json:"shim_present,omitempty"`
	Detail      string  `json:"detail"`
	Hint        string  `json:"hint,omitempty"`
}

type doctorReport struct {
	Ready        bool                   `json:"ready"`
	ReadyDrivers []string               `json:"ready_drivers"`
	Drivers      map[string]doctorCheck `json:"drivers"`
	Landlock     doctorLandlock         `json:"landlock"`
	Devices      map[string]doctorCheck `json:"devices"`
	Binaries     map[string]doctorCheck `json:"binaries"`
	LockshShim   doctorShimCheck        `json:"locksh_shim"`
	LockshGuestd doctorGuestdCheck      `json:"locksh_guestd"`
	Hints        []string               `json:"hints,omitempty"`
}

func runDoctor(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	jsonOut := fs.Bool("json", false, "output readiness report as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	report := collectDoctorReport(ctx)

	if *jsonOut {
		printJSON(report)
	} else {
		printDoctorHuman(report)
	}

	if !report.Ready {
		return errors.New("no sandbox runtime driver ready (install bubblewrap, firecracker, or qemu-system-x86_64)")
	}
	return nil
}

func collectDoctorReport(ctx context.Context) doctorReport {
	report := doctorReport{
		ReadyDrivers: []string{},
		Drivers:      make(map[string]doctorCheck),
		Devices:      make(map[string]doctorCheck),
		Binaries:     make(map[string]doctorCheck),
	}

	// 1. Sandbox runtime drivers (bwrap, firecracker, qemu).
	bw := runtime.NewBwrapDriver()
	bwOK, bwDetail := bw.Available()
	bwHint := ""
	if !bwOK {
		bwHint = "Install bubblewrap (e.g. 'sudo apt install bubblewrap') and ensure unprivileged user namespaces are enabled."
	} else {
		report.ReadyDrivers = append(report.ReadyDrivers, "bwrap")
	}
	report.Drivers["bwrap"] = doctorCheck{OK: bwOK, Path: bw.Binary, Detail: bwDetail, Hint: bwHint}

	fc := runtime.NewFirecrackerDriver()
	fcOK, fcDetail := fc.Available()
	fcHint := ""
	if !fcOK {
		fcHint = "Install Firecracker release binary into PATH and enable /dev/kvm for MicroVM isolation."
	} else {
		report.ReadyDrivers = append(report.ReadyDrivers, "firecracker")
	}
	report.Drivers["firecracker"] = doctorCheck{OK: fcOK, Path: fc.Binary, Detail: fcDetail, Hint: fcHint}

	qm := runtime.NewQemuDriver()
	qmOK, qmDetail := qm.Available()
	qmHint := ""
	if !qmOK {
		qmHint = "Install qemu-system-x86 (e.g. 'sudo apt install qemu-system-x86') and enable /dev/kvm."
	} else {
		report.ReadyDrivers = append(report.ReadyDrivers, "qemu")
	}
	report.Drivers["qemu"] = doctorCheck{OK: qmOK, Path: qm.Binary, Detail: qmDetail, Hint: qmHint}

	report.Ready = len(report.ReadyDrivers) > 0

	// 2. Linux Landlock LSM availability & ABI version.
	llOK, llABI := runtime.LandlockAvailable()
	llDetail := "not supported or disabled by running kernel"
	if llOK {
		llDetail = fmt.Sprintf("enabled (ABI v%d)", llABI)
	}
	report.Landlock = doctorLandlock{
		Available: llOK,
		ABI:       llABI,
		Detail:    llDetail,
	}

	// 3. Kernel devices: /dev/kvm and /dev/vsock.
	report.Devices["/dev/kvm"] = checkDeviceAccess("/dev/kvm", "Enable KVM virtualization (modprobe kvm_intel / kvm_amd) and add user to the 'kvm' group.")
	report.Devices["/dev/vsock"] = checkDeviceAccess("/dev/vsock", "Load vhost_vsock / vsock kernel modules ('sudo modprobe vhost_vsock') for MicroVM vsock transport.")

	// 4. Host binaries: lockctl and git.
	lockctlPath := detectHostBinary("lockctl", []string{"./bin/lockctl"})
	if lockctlPath != "" {
		report.Binaries["lockctl"] = doctorCheck{OK: true, Path: lockctlPath, Detail: lockctlPath}
	} else {
		report.Binaries["lockctl"] = doctorCheck{
			OK:     false,
			Detail: "lockctl binary not found",
			Hint:   "Build static lockctl with 'make build' or 'CGO_ENABLED=0 go build -o bin/lockctl ./cmd/lockctl'.",
		}
	}

	report.Binaries["git"] = probeGit(ctx)

	// 5. Rust locksh-shim detection + live `--check`.
	report.LockshShim = probeShimCheck(ctx)

	// 6. Rust locksh-guestd detection + live `--check`.
	report.LockshGuestd = probeGuestdCheck(ctx)

	// Aggregate actionable hints if not ready or key components are missing.
	if !report.Ready {
		report.Hints = append(report.Hints,
			"Install Bubblewrap for instant unprivileged sandboxes: sudo apt install bubblewrap",
			"Or install Firecracker / QEMU + KVM (/dev/kvm) for hardware MicroVM sandboxes: sudo apt install qemu-system-x86",
		)
	}
	if !report.Binaries["lockctl"].OK && report.Binaries["lockctl"].Hint != "" {
		report.Hints = append(report.Hints, report.Binaries["lockctl"].Hint)
	}
	if !report.LockshShim.Available && report.LockshShim.Hint != "" {
		report.Hints = append(report.Hints, report.LockshShim.Hint)
	}
	if !report.LockshGuestd.Available && report.LockshGuestd.Hint != "" {
		report.Hints = append(report.Hints, report.LockshGuestd.Hint)
	}
	if !report.Binaries["git"].OK && report.Binaries["git"].Hint != "" {
		report.Hints = append(report.Hints, report.Binaries["git"].Hint)
	}

	return report
}

func checkDeviceAccess(devPath, hint string) doctorCheck {
	st, err := os.Stat(devPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return doctorCheck{OK: false, Path: devPath, Detail: "not present", Hint: hint}
		}
		return doctorCheck{OK: false, Path: devPath, Detail: fmt.Sprintf("stat failed: %v", err), Hint: hint}
	}
	if st.IsDir() {
		return doctorCheck{OK: false, Path: devPath, Detail: "unexpected directory", Hint: hint}
	}
	f, err := os.OpenFile(devPath, os.O_RDWR, 0)
	if err != nil {
		return doctorCheck{OK: false, Path: devPath, Detail: fmt.Sprintf("present but not read/write accessible (%v)", err), Hint: hint}
	}
	_ = f.Close()
	return doctorCheck{OK: true, Path: devPath, Detail: "accessible (read/write)"}
}

func detectHostBinary(name string, fallbacks []string) string {
	var candidates []string
	if exe, err := os.Executable(); err == nil {
		candidates = append(candidates, filepath.Join(filepath.Dir(exe), name))
	}
	candidates = append(candidates, fallbacks...)
	for _, c := range candidates {
		abs, err := filepath.Abs(c)
		if err != nil {
			continue
		}
		if st, err := os.Stat(abs); err == nil && !st.IsDir() {
			return abs
		}
	}
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	return ""
}

func probeShimCheck(ctx context.Context) doctorShimCheck {
	hint := "Build Rust locksh-shim with 'cargo build --release --manifest-path rust/locksh-shim/Cargo.toml' or 'make build'."
	path := detectHostBinary("locksh-shim", []string{
		"./bin/locksh-shim",
		"./rust/locksh-shim/target/release/locksh-shim",
	})
	if path == "" {
		return doctorShimCheck{
			Available: false,
			Detail:    "locksh-shim binary not found",
			Hint:      hint,
		}
	}

	probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(probeCtx, path, "--check").CombinedOutput()
	trimmed := strings.TrimSpace(string(out))
	if err != nil {
		return doctorShimCheck{
			Available: false,
			Path:      path,
			Detail:    fmt.Sprintf("locksh-shim --check failed: %v (%s)", err, trimmed),
			Hint:      hint,
		}
	}

	var parsed struct {
		LandlockABI int    `json:"landlock_abi"`
		Seccomp     bool   `json:"seccomp"`
		NoNewPrivs  bool   `json:"no_new_privs"`
		Arch        string `json:"arch"`
	}
	if err := json.Unmarshal([]byte(trimmed), &parsed); err != nil {
		return doctorShimCheck{
			Available: false,
			Path:      path,
			Detail:    fmt.Sprintf("locksh-shim --check invalid JSON: %v (%s)", err, trimmed),
			Hint:      hint,
		}
	}
	llABI := parsed.LandlockABI
	seccomp := parsed.Seccomp
	noNewPrivs := parsed.NoNewPrivs
	return doctorShimCheck{
		Available:   true,
		Path:        path,
		LandlockABI: &llABI,
		Seccomp:     &seccomp,
		NoNewPrivs:  &noNewPrivs,
		Arch:        parsed.Arch,
		Detail: fmt.Sprintf("landlock_abi=%d seccomp=%v no_new_privs=%v arch=%s",
			parsed.LandlockABI, parsed.Seccomp, parsed.NoNewPrivs, parsed.Arch),
	}
}

func probeGuestdCheck(ctx context.Context) doctorGuestdCheck {
	hint := "Build Rust locksh-guestd with 'cargo build --release --manifest-path rust/locksh-guestd/Cargo.toml' or 'make build'."
	path := detectHostBinary("locksh-guestd", []string{
		"./bin/locksh-guestd",
		"./rust/locksh-guestd/target/release/locksh-guestd",
	})
	if path == "" {
		return doctorGuestdCheck{
			Available: false,
			Detail:    "locksh-guestd binary not found",
			Hint:      hint,
		}
	}

	probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(probeCtx, path, "--check").CombinedOutput()
	trimmed := strings.TrimSpace(string(out))
	if err != nil {
		return doctorGuestdCheck{
			Available: false,
			Path:      path,
			Detail:    fmt.Sprintf("locksh-guestd --check failed: %v (%s)", err, trimmed),
			Hint:      hint,
		}
	}

	var parsed struct {
		Vsock       bool   `json:"vsock"`
		Port        uint32 `json:"port"`
		ShimPresent bool   `json:"shim_present"`
	}
	if err := json.Unmarshal([]byte(trimmed), &parsed); err != nil {
		return doctorGuestdCheck{
			Available: false,
			Path:      path,
			Detail:    fmt.Sprintf("locksh-guestd --check invalid JSON: %v (%s)", err, trimmed),
			Hint:      hint,
		}
	}
	vsock := parsed.Vsock
	port := parsed.Port
	shimPresent := parsed.ShimPresent
	return doctorGuestdCheck{
		Available:   true,
		Path:        path,
		Vsock:       &vsock,
		Port:        &port,
		ShimPresent: &shimPresent,
		Detail: fmt.Sprintf("vsock=%v port=%d shim_present=%v",
			parsed.Vsock, parsed.Port, parsed.ShimPresent),
	}
}

func probeGit(ctx context.Context) doctorCheck {
	p, err := exec.LookPath("git")
	if err != nil {
		return doctorCheck{
			OK:     false,
			Detail: "git binary not found in PATH",
			Hint:   "Install git (e.g. 'sudo apt install git') for brokered git status/diff/push operations.",
		}
	}
	probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, vErr := exec.CommandContext(probeCtx, p, "--version").CombinedOutput()
	detail := p
	if vErr == nil {
		ver := strings.TrimSpace(string(out))
		if ver != "" {
			detail = fmt.Sprintf("%s (%s)", p, ver)
		}
	}
	return doctorCheck{OK: true, Path: p, Detail: detail}
}

func printDoctorHuman(r doctorReport) {
	statusTag := func(ok bool, optional bool) string {
		if ok {
			return "[OK]  "
		}
		if optional {
			return "[WARN]"
		}
		return "[FAIL]"
	}

	fmt.Println("lock-ai host preflight diagnostics (doctor)")
	fmt.Println()
	fmt.Println("Sandbox Drivers:")
	for _, name := range []string{"bwrap", "firecracker", "qemu"} {
		chk := r.Drivers[name]
		fmt.Printf("  %s %-16s %s\n", statusTag(chk.OK, r.Ready), name, chk.Detail)
	}

	fmt.Println()
	fmt.Println("Kernel & Virtualization Devices:")
	fmt.Printf("  %s %-16s %s\n", statusTag(r.Landlock.Available, true), "landlock", r.Landlock.Detail)
	for _, dev := range []string{"/dev/kvm", "/dev/vsock"} {
		chk := r.Devices[dev]
		fmt.Printf("  %s %-16s %s\n", statusTag(chk.OK, true), dev, chk.Detail)
	}

	fmt.Println()
	fmt.Println("Tooling & Rust Confinement Binaries:")
	lc := r.Binaries["lockctl"]
	fmt.Printf("  %s %-16s %s\n", statusTag(lc.OK, true), "lockctl", lc.Detail)
	if r.LockshShim.Available {
		fmt.Printf("  %s %-16s %s (%s)\n", statusTag(true, true), "locksh-shim", r.LockshShim.Path, r.LockshShim.Detail)
	} else {
		fmt.Printf("  %s %-16s %s\n", statusTag(false, true), "locksh-shim", r.LockshShim.Detail)
	}
	if r.LockshGuestd.Available {
		fmt.Printf("  %s %-16s %s (%s)\n", statusTag(true, true), "locksh-guestd", r.LockshGuestd.Path, r.LockshGuestd.Detail)
	} else {
		fmt.Printf("  %s %-16s %s\n", statusTag(false, true), "locksh-guestd", r.LockshGuestd.Detail)
	}
	gt := r.Binaries["git"]
	fmt.Printf("  %s %-16s %s\n", statusTag(gt.OK, true), "git", gt.Detail)

	fmt.Println()
	if r.Ready {
		fmt.Printf("Result: READY (%d sandbox driver(s) available: %s)\n", len(r.ReadyDrivers), strings.Join(r.ReadyDrivers, ", "))
	} else {
		fmt.Println("Result: NOT READY (no sandbox runtime driver available)")
	}
	if len(r.Hints) > 0 {
		fmt.Println()
		fmt.Println("Actionable Hints:")
		for _, h := range r.Hints {
			fmt.Printf("  - %s\n", h)
		}
	}
}

func runAudit(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	addr := fs.String("addr", "", "control plane URL")
	limit := fs.Int("limit", 30, "number of recent audit events")
	if err := fs.Parse(args); err != nil {
		return err
	}
	c := control.NewClient(*addr)
	evs, err := c.AuditRecent(ctx, *limit)
	if err != nil {
		return err
	}
	printJSON(evs)
	return nil
}

func runMetrics(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("metrics", flag.ContinueOnError)
	addr := fs.String("addr", "", "control plane URL")
	jsonOut := fs.Bool("json", false, "output metrics as JSON instead of Prometheus text")
	if err := fs.Parse(args); err != nil {
		return err
	}
	c := control.NewClient(*addr)
	if *jsonOut {
		snap, err := c.Metrics(ctx)
		if err != nil {
			return err
		}
		printJSON(snap)
		return nil
	}
	text, err := c.MetricsPrometheus(ctx)
	if err != nil {
		return err
	}
	fmt.Print(text)
	if !strings.HasSuffix(text, "\n") {
		fmt.Println()
	}
	return nil
}

func runWatch(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("watch", flag.ContinueOnError)
	addr := fs.String("addr", "", "control plane URL")
	sandbox := fs.String("sandbox", "", "optional sandbox ID filter")
	if err := fs.Parse(args); err != nil {
		return err
	}
	filter := strings.TrimSpace(*sandbox)
	c := control.NewClient(*addr)
	if filter != "" {
		fmt.Fprintf(os.Stderr, "[lockai] watching live security audit stream for sandbox %s (Ctrl-C to stop)\n", filter)
	} else {
		fmt.Fprintf(os.Stderr, "[lockai] watching live security audit stream (Ctrl-C to stop)\n")
	}

	err := c.StreamAudit(ctx, func(ev policy.AuditEvent) {
		if filter != "" && ev.SandboxID != filter {
			return
		}
		fmt.Print(formatWatchEvent(ev))
	})
	if errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}

func formatWatchEvent(ev policy.AuditEvent) string {
	ts := ev.Timestamp
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	tsStr := ts.UTC().Format("2006-01-02T15:04:05Z")
	decision := strings.ToUpper(strings.TrimSpace(ev.Decision))
	if decision == "" {
		decision = "INFO"
	}

	var b strings.Builder
	fmt.Fprintf(&b, "%s [%-13s]", tsStr, decision)
	if ev.SandboxID != "" {
		fmt.Fprintf(&b, " sandbox=%s", ev.SandboxID)
	}
	if ev.Actor != "" {
		fmt.Fprintf(&b, " actor=%s", ev.Actor)
	}
	if ev.SessionID != "" {
		fmt.Fprintf(&b, " session=%s", ev.SessionID)
	}
	if ev.Action != "" {
		fmt.Fprintf(&b, " action=%s", ev.Action)
	}
	if ev.Target != "" {
		fmt.Fprintf(&b, " target=%s", ev.Target)
	}
	if ev.Reason != "" {
		fmt.Fprintf(&b, " reason=%q", ev.Reason)
	}
	b.WriteByte('\n')

	if ev.Decision == policy.AuditDecisionRequest {
		sb := ev.SandboxID
		if sb == "" {
			sb = "<sandbox>"
		}
		reqID := ""
		if ev.Metadata != nil {
			reqID = strings.TrimSpace(ev.Metadata["request_id"])
		}
		if reqID == "" {
			reqID = "<req-id>"
		}
		fmt.Fprintf(&b, "  >>> REQUEST ALERT target=%q reason=%q\n", ev.Target, ev.Reason)
		fmt.Fprintf(&b, "      approve: lockai requests approve %s %s\n", sb, reqID)
		fmt.Fprintf(&b, "      deny:    lockai requests deny %s %s\n", sb, reqID)
	}

	return b.String()
}

func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// runDemo executes a live, self-contained end-to-end demonstration of every core lock-ai feature:
// fast sandbox startup, Rust locksh-shim seccomp+deny-net enforcement, multi-agent shared workspace
// & internal bus, live permission request -> on-the-fly policy update -> secret-masked web fetch,
// dynamic external-repo plugin invocation, and explicit export/emit before ephemeral workspace reset.
func runDemo(ctx context.Context) error {
	fmt.Println("=== lock-ai Live End-to-End Security & Multi-Agent Demo ===")

	tmpRoot, err := os.MkdirTemp("", "lockai-demo-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpRoot)

	seedDir := filepath.Join(tmpRoot, "seed-project")
	if err := os.MkdirAll(seedDir, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(seedDir, "README.txt"), []byte("original-host-project\n"), 0o644); err != nil {
		return err
	}

	// Start a mock external API server on host (to test brokered web.fetch + secret injection & redaction).
	mockAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"service":"mock-docs","received_auth":%q,"status":"ok"}`, auth)
	}))
	defer mockAPI.Close()

	// Start a mock external-repo plugin server registering custom tool `ext.summarize`.
	mockPlugin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/invoke") {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"ok":true,"result":{"plugin":"external-repo","summary":"processed-by-custom-tool"}}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"action":"defer","note":"recorded in external backlog"}`)
	}))
	defer mockPlugin.Close()

	// Configure a strict least-privilege policy with a host-held secret (NEVER exposed to sandbox!).
	pol := policy.DefaultPolicy()
	pol.Name = "demo-locked-policy"
	pol.Network.AllowPrivateIPs = true
	pol.Filesystem.AllowHostExport = true
	pol.Capabilities.Allow = append(pol.Capabilities.Allow, "export.artifact", "emit.response", "plugin.*", "ext.*")
	pol.Secrets = []policy.SecretRule{
		{
			Name:           "demo-api-key",
			Placeholder:    "LOCKAI_SECRET_DEMO_KEY",
			EnvVar:         "LOCKAI_DEMO_REAL_SECRET",
			AllowedDomains: []string{"127.0.0.1"},
			HeaderName:     "Authorization",
			HeaderPrefix:   "Bearer ",
		},
	}

	stateDir := filepath.Join(tmpRoot, "state")
	orch, err := control.NewOrchestrator(control.DaemonConfig{
		StateDir:      stateDir,
		ExportDir:     filepath.Join(stateDir, "exports"),
		DefaultDriver: runtime.DriverBwrap,
		DefaultPolicy: pol,
		EnableProxy:   true,
		AuditLogPath:  filepath.Join(stateDir, "audit.jsonl"),
	})
	if err != nil {
		return err
	}
	defer orch.Close()
	orch.Secrets().Set("demo-api-key", "super-secret-host-token-999")

	srv := control.NewServer(orch)
	apiServer := httptest.NewServer(srv.Handler())
	defer apiServer.Close()
	client := control.NewClient(apiServer.URL)

	h, err := client.Health(ctx)
	if err != nil {
		return err
	}
	fmt.Printf("[1] Control plane ready: lockctl=%s | rust-shim=%s | landlock=%v (abi=%d)\n",
		h.Lockctl, h.Shim, h.Landlock.Available, h.Landlock.ABI)

	// Hot-register external-repo plugin.
	_, err = client.RegisterPlugin(ctx, requests.PluginManifest{
		ID:              "external-demo-repo",
		Name:            "External Repo Demo",
		Version:         "0.1.0",
		Kind:            requests.PluginKindHTTP,
		Endpoint:        mockPlugin.URL,
		HandlesRequests: []protocol.AgentRequestKind{protocol.RequestKindFeature, protocol.RequestKindTool},
		Tools: []requests.PluginToolDef{
			{Name: "ext.summarize", Category: "plugin", Description: "Custom tool from another repo"},
		},
		Enabled: true,
	})
	if err != nil {
		return err
	}

	// Provision fast locked sandbox seeded from host project.
	sb, err := client.CreateSandbox(ctx, control.CreateSandboxRequest{
		Name:       "demo-project",
		Driver:     runtime.DriverBwrap,
		SeedDir:    seedDir,
		UseSeccomp: h.Shim != "",
	})
	if err != nil {
		return err
	}
	fmt.Printf("[2] Sandbox %s booted in %dms (driver=%s, workspace=%s)\n",
		sb.ID, sb.BootDurationMs, sb.Driver, sb.WorkspaceDir)

	// Spawn TWO concurrent agent sessions inside the SAME locked sandbox.
	coder, err := client.SpawnSession(ctx, sb.ID, control.SpawnSessionRequest{
		Name: "coder",
		Role: "coder",
		Cmd:  []string{"/bin/sh"},
	})
	if err != nil {
		return err
	}
	reviewer, err := client.SpawnSession(ctx, sb.ID, control.SpawnSessionRequest{
		Name: "reviewer",
		Role: "reviewer",
		Cmd:  []string{"/bin/sh"},
	})
	if err != nil {
		return err
	}
	fmt.Printf("[3] Spawned 2 collaborating sessions in shared sandbox: %s (coder) & %s (reviewer)\n", coder.ID, reviewer.ID)

	// Helper to run a command in a session and wait for executed output marker (immune to PTY input echo).
	runInSession := func(sessName, script string) (string, error) {
		nonce := fmt.Sprintf("%d", time.Now().UnixNano())
		marker := "__DONE_" + nonce + "__"
		sctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		var buf strings.Builder
		doneCh := make(chan struct{})
		go func() {
			defer close(doneCh)
			_ = client.StreamSession(sctx, sb.ID, sessName, func(chunk []byte) {
				buf.Write(chunk)
				if strings.Contains(buf.String(), marker) {
					cancel()
				}
			})
		}()
		time.Sleep(120 * time.Millisecond)
		cmdLine := fmt.Sprintf("%s; printf '%%s%%s\\n' '__DONE_' '%s__'\n", script, nonce)
		if err := client.SendInput(ctx, sb.ID, sessName, []byte(cmdLine)); err != nil {
			cancel()
			return "", err
		}
		<-doneCh
		return buf.String(), nil
	}

	// Step 4: Prove direct internet is blocked at the kernel level (unshare-net + Rust locksh-shim seccomp --deny-net).
	out, err := runInSession("coder", "python3 -c \"import socket; socket.socket(socket.AF_INET, socket.SOCK_STREAM)\" 2>&1 || echo DIRECT_NET_BLOCKED")
	if err != nil {
		return err
	}
	if !strings.Contains(out, "DIRECT_NET_BLOCKED") {
		return fmt.Errorf("expected direct AF_INET to be blocked, got:\n%s", out)
	}
	fmt.Println("[4] Kernel security verified: direct AF_INET socket inside sandbox was BLOCKED (EPERM / unshare-net)")

	// Step 5: Multi-agent collaboration — coder writes file & publishes on internal bus; reviewer sees BOTH.
	_, err = runInSession("coder", "echo 'built by coder' > /workspace/patch.txt && lockctl bus pub --channel review 'patch.txt is ready for review'")
	if err != nil {
		return err
	}
	revOut, err := runInSession("reviewer", "cat /workspace/patch.txt && lockctl bus poll --channel review")
	if err != nil {
		return err
	}
	if !strings.Contains(revOut, "built by coder") || !strings.Contains(revOut, "patch.txt is ready for review") {
		return fmt.Errorf("expected reviewer to see shared file and bus message, got:\n%s", revOut)
	}
	fmt.Println("[5] Multi-agent collaboration verified: reviewer read coder's /workspace/patch.txt AND internal bus message")

	// Step 6: Brokered web.fetch denied by default -> agent requests permission -> approved live -> succeeds with secret redaction!
	denyOut, err := runInSession("coder", fmt.Sprintf("lockctl web fetch %s 2>&1 || echo FETCH_DENIED", mockAPI.URL))
	if err != nil {
		return err
	}
	if !strings.Contains(denyOut, "FETCH_DENIED") {
		return fmt.Errorf("expected web.fetch to be denied initially, got:\n%s", denyOut)
	}
	fmt.Println("[6] Default-deny broker verified: lockctl web fetch blocked before grant")

	// Coder requests permission for 127.0.0.1 + capability web.fetch, AND submits a feature request!
	_, err = runInSession("coder", "lockctl req permission --target 127.0.0.1 --reason 'need mock docs API' --ttl 300")
	if err != nil {
		return err
	}
	_, err = runInSession("coder", "lockctl req feature --title 'Add SQL inspector tool' --reason 'Need read-only SQLite/PG queries'")
	if err != nil {
		return err
	}
	reqs, err := client.ListRequests(ctx, sb.ID, "")
	if err != nil {
		return err
	}
	for _, r := range reqs {
		if r.Kind == "permission" {
			_, err = client.ApproveRequest(ctx, sb.ID, r.ID, control.RequestDecisionRequest{Actor: "demo-operator", Note: "approved live"})
			if err != nil {
				return err
			}
		}
	}
	// Also grant web.fetch capability live on the fly!
	_, err = client.AddGrant(ctx, sb.ID, control.AddGrantRequest{
		Kind:       policy.GrantKindCapability,
		Target:     "web.fetch",
		TTLSeconds: 300,
		Actor:      "demo-operator",
		Reason:     "enable gated web fetch live",
	})
	if err != nil {
		return err
	}
	okFetch, err := runInSession("coder", fmt.Sprintf("lockctl web fetch %s", mockAPI.URL))
	if err != nil {
		return err
	}
	if !strings.Contains(okFetch, "mock-docs") || !strings.Contains(okFetch, "[REDACTED]") || strings.Contains(okFetch, "super-secret-host-token-999") {
		return fmt.Errorf("expected secret-injected & redacted web fetch, got:\n%s", okFetch)
	}
	fmt.Println("[7] On-the-fly live approval + credential masking verified: host injected real token, redacted it from response!")

	// Step 7: Invoke external-repo custom tool from inside the locked sandbox!
	plugOut, err := runInSession("reviewer", `lockctl tool call ext.summarize '{"file":"patch.txt"}'`)
	if err != nil {
		return err
	}
	if !strings.Contains(plugOut, "processed-by-custom-tool") {
		return fmt.Errorf("expected external plugin response, got:\n%s", plugOut)
	}
	fmt.Println("[8] External-repo plugin SPI verified: reviewer invoked ext.summarize through broker")

	// Step 8: Explicit persistence (export + emit) before ephemeral workspace reset!
	// DefaultPolicy marks export.artifact as RequireApproval — approve it live on the fly!
	_, err = client.AddGrant(ctx, sb.ID, control.AddGrantRequest{
		Kind:       policy.GrantKindCapability,
		Target:     "export.artifact",
		TTLSeconds: 300,
		Actor:      "demo-operator",
		Reason:     "approve final artifact export",
	})
	if err != nil {
		return err
	}
	expOut, err := runInSession("coder", `lockctl export patch.txt && lockctl emit --kind summary --title "demo-complete" '{"status":"all_passed"}'`)
	if err != nil {
		return err
	}
	if !strings.Contains(expOut, "sha256") {
		return fmt.Errorf("expected export sha256 output, got:\n%s", expOut)
	}
	outputs, err := client.EmittedOutputs(ctx, sb.ID)
	if err != nil || len(outputs) == 0 {
		return fmt.Errorf("expected emitted outputs, err=%v count=%d", err, len(outputs))
	}

	// Reset ephemeral workspace -> patch.txt vanishes from sandbox, host seed untouched, exported artifact & emitted outputs survive!
	if err := client.ResetSandbox(ctx, sb.ID); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(seedDir, "patch.txt")); err == nil {
		return errors.New("host seed directory was unexpectedly mutated")
	}
	exportedFile := filepath.Join(stateDir, "exports", sb.ID, "patch.txt")
	if _, err := os.Stat(exportedFile); err != nil {
		return fmt.Errorf("expected exported artifact at %s: %w", exportedFile, err)
	}
	fmt.Printf("[9] Ephemeral-yet-persistent lifecycle verified: workspace reset cleanly, host seed untouched, explicit export persisted (%s) & %d emitted output(s) saved!\n",
		exportedFile, len(outputs))

	fmt.Println("=== ALL DEMO CHECKS PASSED ===")
	return nil
}

func printUsage() {
	fmt.Print(`lockai - MicroVM + locked multi-agent sandbox control plane

Usage:
  lockai daemon [--listen 127.0.0.1:7700] [--policy file.yaml] [--driver auto]
  lockai up [configs/project-team.yaml]                Launch a multi-agent project team from a manifest
  lockai down [manifest.yaml|json | sandbox-id]        Tear down a sandbox by manifest or sandbox ID/name
  lockai doctor [--json]                               Run standalone host readiness & preflight diagnostics
  lockai demo                                          Run live end-to-end verification showcase
  lockai health                                        Check drivers, Landlock, and Rust locksh-shim via daemon
  lockai metrics [--json]                              Fetch operational & security metrics (Prometheus or JSON)
  lockai watch [--sandbox <id>]                        Stream live security audit events & request alerts (SSE)
  lockai sandbox <create|list|get|checkpoint|restore|reset|destroy> [flags]
  lockai diff <sandbox>                                Inspect ephemeral workspace changes vs seed
  lockai session <spawn|list|send|stop> [flags]
  lockai attach <sandbox>/<session>                    Open interactive terminal prompt window (Ctrl-] detach)
  lockai policy <show|apply|allow-domain|allow-cap|allow-git-push|revoke> [flags]
  lockai requests <list|approve|deny|fulfill> [flags]
  lockai plugins <list|register|unregister> [flags]
  lockai bus <sandbox>                                 View internal agent-to-agent messages
  lockai outputs <sandbox>                             View explicitly emitted agent outputs
  lockai audit [--limit 30]                            View recent security audit events

Environment:
  LOCKAI_ADDR       Control plane URL (default: http://127.0.0.1:7700)
  LOCKAI_API_TOKEN  Optional Bearer token for control plane authentication
`)
}

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/lock-ai/lock-ai/pkg/broker"
	"github.com/lock-ai/lock-ai/pkg/protocol"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "lockctl: %v\n", err)
		os.Exit(1)
	}
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func brokerEndpoint() string {
	if v := strings.TrimSpace(os.Getenv("LOCKAI_BROKER")); v != "" {
		return v
	}
	return "/run/lockai/broker.sock"
}

func baseEnvelope(msgType protocol.MessageType, payload any) (protocol.Envelope, error) {
	var raw json.RawMessage
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return protocol.Envelope{}, err
		}
		raw = b
	}
	return protocol.Envelope{
		ID:           fmt.Sprintf("ctl-%d", time.Now().UnixNano()),
		Type:         msgType,
		SandboxID:    envOr("LOCKAI_SANDBOX_ID", "default"),
		SessionID:    envOr("LOCKAI_SESSION_ID", "cli"),
		AgentName:    envOr("LOCKAI_AGENT_NAME", "agent"),
		SessionToken: strings.TrimSpace(os.Getenv("LOCKAI_SESSION_TOKEN")),
		Payload:      raw,
		Timestamp:    time.Now().UTC(),
	}, nil
}

func callBroker(msgType protocol.MessageType, payload any, timeout time.Duration) (*protocol.Response, error) {
	env, err := baseEnvelope(msgType, payload)
	if err != nil {
		return nil, err
	}
	resp, err := protocol.Call(brokerEndpoint(), env, timeout)
	if err != nil {
		return nil, err
	}
	if !resp.OK {
		if resp.ErrorCode != "" {
			return resp, fmt.Errorf("[%s] %s", resp.ErrorCode, resp.Error)
		}
		return resp, errors.New(resp.Error)
	}
	return resp, nil
}

func printJSON(raw json.RawMessage) {
	if len(raw) == 0 {
		fmt.Println("{}")
		return
	}
	var pretty any
	if err := json.Unmarshal(raw, &pretty); err == nil {
		if b, err := json.MarshalIndent(pretty, "", "  "); err == nil {
			fmt.Println(string(b))
			return
		}
	}
	fmt.Println(string(raw))
}

func run(args []string) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		printUsage()
		return nil
	}

	switch args[0] {
	case "ping":
		resp, err := callBroker(protocol.MsgPing, nil, 5*time.Second)
		if err != nil {
			return err
		}
		printJSON(resp.Payload)
		return nil

	case "policy":
		resp, err := callBroker(protocol.MsgPolicySummary, nil, 5*time.Second)
		if err != nil {
			return err
		}
		printJSON(resp.Payload)
		return nil

	case "info":
		resp, err := callBroker(protocol.MsgSessionInfo, nil, 5*time.Second)
		if err != nil {
			return err
		}
		printJSON(resp.Payload)
		return nil

	case "web":
		return runWeb(args[1:])

	case "git":
		return runGit(args[1:])

	case "export":
		return runExport(args[1:])

	case "emit":
		return runEmit(args[1:])

	case "tool", "tools":
		return runTool(args[1:])

	case "req", "request":
		return runRequest(args[1:])

	case "bus":
		return runBus(args[1:])

	case "mcp":
		adapter := broker.NewMCPAdapter(
			brokerEndpoint(),
			envOr("LOCKAI_SANDBOX_ID", "default"),
			envOr("LOCKAI_SESSION_ID", "mcp"),
			envOr("LOCKAI_AGENT_NAME", "mcp-agent"),
		)
		return adapter.Serve(context.Background(), os.Stdin, os.Stdout)

	default:
		return fmt.Errorf("unknown subcommand %q (run 'lockctl help')", args[0])
	}
}

func runWeb(args []string) error {
	if len(args) == 0 || args[0] != "fetch" {
		return errors.New("usage: lockctl web fetch [--method GET] [--header K:V] [--body STR] [--raw] <url>")
	}
	fs := flag.NewFlagSet("web fetch", flag.ContinueOnError)
	method := fs.String("method", "GET", "HTTP method")
	body := fs.String("body", "", "request body")
	rawOut := fs.Bool("raw", false, "print response body only")
	timeoutMs := fs.Int("timeout-ms", 15000, "request timeout in ms")
	var headers multiFlag
	fs.Var(&headers, "header", "request header in Key:Value form (repeatable)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return errors.New("missing URL")
	}
	hdrMap := make(map[string]string)
	for _, h := range headers {
		k, v, ok := strings.Cut(h, ":")
		if ok {
			hdrMap[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	callArgs, _ := json.Marshal(broker.WebFetchArgs{
		URL:       fs.Arg(0),
		Method:    *method,
		Headers:   hdrMap,
		Body:      *body,
		TimeoutMs: *timeoutMs,
	})
	resp, err := callBroker(protocol.MsgCapabilityCall, protocol.CapabilityCallPayload{
		Capability: "web.fetch",
		Args:       callArgs,
		TimeoutMs:  *timeoutMs + 2000,
	}, time.Duration(*timeoutMs+5000)*time.Millisecond)
	if err != nil {
		return err
	}
	if *rawOut {
		var res broker.WebFetchResult
		if err := json.Unmarshal(resp.Payload, &res); err == nil {
			fmt.Print(res.Body)
			return nil
		}
	}
	printJSON(resp.Payload)
	return nil
}

func runGit(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: lockctl git <status|diff|patch|fetch|push> [flags]")
	}
	sub := args[0]
	switch sub {
	case "status":
		resp, err := callBroker(protocol.MsgCapabilityCall, protocol.CapabilityCallPayload{
			Capability: "git.status",
			Args:       json.RawMessage(`{}`),
		}, 15*time.Second)
		if err != nil {
			return err
		}
		printJSON(resp.Payload)
		return nil
	case "diff":
		fs := flag.NewFlagSet("git diff", flag.ContinueOnError)
		staged := fs.Bool("staged", false, "show staged diff")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		a, _ := json.Marshal(broker.GitDiffArgs{Staged: *staged})
		resp, err := callBroker(protocol.MsgCapabilityCall, protocol.CapabilityCallPayload{
			Capability: "git.diff",
			Args:       a,
		}, 15*time.Second)
		if err != nil {
			return err
		}
		printJSON(resp.Payload)
		return nil
	case "patch":
		fs := flag.NewFlagSet("git patch", flag.ContinueOnError)
		staged := fs.Bool("staged", false, "include only staged changes")
		ref := fs.String("ref", "", "optional base git ref (e.g. HEAD)")
		doExport := fs.Bool("export", false, "persist patch to host export directory")
		name := fs.String("name", "changes.patch", "destination filename when --export is set")
		rawOut := fs.Bool("raw", false, "print unified patch text only")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		destName := ""
		if *doExport {
			destName = *name
		}
		a, _ := json.Marshal(broker.GitPatchArgs{
			Staged:   *staged,
			Ref:      *ref,
			Export:   *doExport,
			DestName: destName,
		})
		resp, err := callBroker(protocol.MsgCapabilityCall, protocol.CapabilityCallPayload{
			Capability: "git.patch",
			Args:       a,
		}, 30*time.Second)
		if err != nil {
			return err
		}
		if *rawOut {
			var res broker.GitPatchResult
			if err := json.Unmarshal(resp.Payload, &res); err == nil {
				fmt.Print(res.Patch)
				return nil
			}
		}
		printJSON(resp.Payload)
		return nil
	case "fetch":
		fs := flag.NewFlagSet("git fetch", flag.ContinueOnError)
		remote := fs.String("remote", "origin", "remote name")
		branch := fs.String("branch", "", "branch name")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		a, _ := json.Marshal(broker.GitFetchArgs{Remote: *remote, Ref: *branch})
		resp, err := callBroker(protocol.MsgCapabilityCall, protocol.CapabilityCallPayload{
			Capability: "git.fetch",
			Args:       a,
		}, 60*time.Second)
		if err != nil {
			return err
		}
		printJSON(resp.Payload)
		return nil
	case "push":
		fs := flag.NewFlagSet("git push", flag.ContinueOnError)
		remote := fs.String("remote", "origin", "remote name")
		branch := fs.String("branch", "", "branch name")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *branch == "" && fs.NArg() > 0 {
			*branch = fs.Arg(0)
		}
		a, _ := json.Marshal(broker.GitPushArgs{Remote: *remote, Branch: *branch})
		resp, err := callBroker(protocol.MsgCapabilityCall, protocol.CapabilityCallPayload{
			Capability: "git.push",
			Args:       a,
		}, 60*time.Second)
		if err != nil {
			return err
		}
		printJSON(resp.Payload)
		return nil
	default:
		return fmt.Errorf("unknown git action %q (supported: status, diff, patch, fetch, push)", sub)
	}
}

func runExport(args []string) error {
	fs := flag.NewFlagSet("export", flag.ContinueOnError)
	destName := fs.String("name", "", "optional destination name")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return errors.New("usage: lockctl export [--name dest] <relative-workspace-path>")
	}
	p := filepath.Clean(fs.Arg(0))
	a, _ := json.Marshal(broker.ExportArtifactArgs{Path: p, DestName: *destName})
	resp, err := callBroker(protocol.MsgCapabilityCall, protocol.CapabilityCallPayload{
		Capability: "export.artifact",
		Args:       a,
	}, 30*time.Second)
	if err != nil {
		return err
	}
	printJSON(resp.Payload)
	return nil
}

func runEmit(args []string) error {
	fs := flag.NewFlagSet("emit", flag.ContinueOnError)
	kind := fs.String("kind", "result", "output kind: result|summary|patch|event")
	title := fs.String("title", "output", "output title")
	jsonData := fs.String("json", "", "JSON payload")
	textData := fs.String("text", "", "plain text payload")
	if err := fs.Parse(args); err != nil {
		return err
	}
	var data json.RawMessage
	switch {
	case *jsonData != "":
		data = json.RawMessage(*jsonData)
	case *textData != "":
		b, _ := json.Marshal(*textData)
		data = b
	case fs.NArg() > 0:
		arg := strings.Join(fs.Args(), " ")
		if json.Valid([]byte(arg)) {
			data = json.RawMessage(arg)
		} else {
			b, _ := json.Marshal(arg)
			data = b
		}
	default:
		data = json.RawMessage(`{}`)
	}
	a, _ := json.Marshal(broker.EmitResponseArgs{
		Kind:  *kind,
		Title: *title,
		Data:  data,
	})
	resp, err := callBroker(protocol.MsgCapabilityCall, protocol.CapabilityCallPayload{
		Capability: "emit.response",
		Args:       a,
	}, 15*time.Second)
	if err != nil {
		return err
	}
	printJSON(resp.Payload)
	return nil
}

func runTool(args []string) error {
	if len(args) == 0 || args[0] == "list" {
		resp, err := callBroker(protocol.MsgCapabilityList, nil, 10*time.Second)
		if err != nil {
			return err
		}
		printJSON(resp.Payload)
		return nil
	}
	if args[0] == "call" {
		if len(args) < 2 {
			return errors.New("usage: lockctl tool call <capability-name> [json-args]")
		}
		capName := args[1]
		rawArgs := json.RawMessage(`{}`)
		if len(args) >= 3 {
			rawArgs = json.RawMessage(args[2])
		}
		resp, err := callBroker(protocol.MsgCapabilityCall, protocol.CapabilityCallPayload{
			Capability: capName,
			Args:       rawArgs,
		}, 60*time.Second)
		if err != nil {
			return err
		}
		printJSON(resp.Payload)
		return nil
	}
	return errors.New("usage: lockctl tool <list|call> ...")
}

func runRequest(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: lockctl req <permission|feature|tool|status> [flags]")
	}
	sub := args[0]
	if sub == "status" {
		if len(args) < 2 {
			return errors.New("usage: lockctl req status <request-id>")
		}
		resp, err := callBroker(protocol.MsgRequestStatus, protocol.AgentRequestStatusPayload{
			RequestID: args[1],
		}, 10*time.Second)
		if err != nil {
			return err
		}
		printJSON(resp.Payload)
		return nil
	}

	var kind protocol.AgentRequestKind
	switch sub {
	case "permission", "perm":
		kind = protocol.RequestKindPermission
	case "feature":
		kind = protocol.RequestKindFeature
	case "tool":
		kind = protocol.RequestKindTool
	default:
		return fmt.Errorf("unknown request kind %q (use permission, feature, tool, or status)", sub)
	}

	fs := flag.NewFlagSet("req", flag.ContinueOnError)
	title := fs.String("title", "", "short request title")
	reason := fs.String("reason", "", "justification for the request")
	target := fs.String("target", "", "target domain, capability, or tool name")
	scope := fs.String("scope", "sandbox", "scope: sandbox or session")
	ttlSec := fs.Int("ttl", 600, "requested grant TTL in seconds")
	specJSON := fs.String("spec", "", "optional JSON spec for external repos")
	wait := fs.Bool("wait", false, "block until approved/denied or timeout")
	waitSec := fs.Int("wait-timeout", 60, "wait timeout in seconds")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *target == "" && fs.NArg() > 0 {
		*target = fs.Arg(0)
	}
	if *title == "" {
		*title = fmt.Sprintf("Request %s: %s", kind, *target)
	}
	if *reason == "" {
		*reason = "Requested by agent session"
	}
	var spec json.RawMessage
	if *specJSON != "" {
		spec = json.RawMessage(*specJSON)
	}
	timeout := 15 * time.Second
	if *wait {
		timeout = time.Duration(*waitSec+10) * time.Second
	}
	resp, err := callBroker(protocol.MsgRequestSubmit, protocol.AgentRequestPayload{
		Kind:          kind,
		Title:         *title,
		Justification: *reason,
		Target:        *target,
		Scope:         *scope,
		TTLSeconds:    *ttlSec,
		Spec:          spec,
		Wait:          *wait,
		WaitTimeoutMs: *waitSec * 1000,
	}, timeout)
	if err != nil {
		return err
	}
	printJSON(resp.Payload)
	return nil
}

func runBus(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: lockctl bus <pub|poll|watch|channels> ...")
	}
	switch args[0] {
	case "pub", "send":
		fs := flag.NewFlagSet("bus pub", flag.ContinueOnError)
		channel := fs.String("channel", "general", "channel name (e.g. general, review, @coder)")
		kind := fs.String("kind", "chat", "message kind: chat|handoff|artifact|status")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() < 1 {
			return errors.New("usage: lockctl bus pub [--channel general] [--kind chat] <message>")
		}
		resp, err := callBroker(protocol.MsgBusPublish, protocol.BusPublishPayload{
			Channel: *channel,
			Kind:    *kind,
			Body:    strings.Join(fs.Args(), " "),
		}, 10*time.Second)
		if err != nil {
			return err
		}
		printJSON(resp.Payload)
		return nil

	case "poll", "inbox":
		fs := flag.NewFlagSet("bus poll", flag.ContinueOnError)
		channel := fs.String("channel", "", "channel filter")
		afterID := fs.Uint64("after", 0, "return messages after this ID")
		limit := fs.Int("limit", 50, "max messages")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		resp, err := callBroker(protocol.MsgBusPoll, protocol.BusPollPayload{
			Channel: *channel,
			AfterID: *afterID,
			Limit:   *limit,
		}, 10*time.Second)
		if err != nil {
			return err
		}
		printJSON(resp.Payload)
		return nil

	case "watch", "wait":
		fs := flag.NewFlagSet("bus watch", flag.ContinueOnError)
		channel := fs.String("channel", "", "channel filter (default: all channels)")
		afterID := fs.Uint64("after", 0, "return messages after this ID")
		timeoutSec := fs.Int("timeout", 30, "wait timeout in seconds (max 60)")
		limit := fs.Int("limit", 50, "max messages per batch")
		once := fs.Bool("once", false, "print single BusPollResponse JSON and exit")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}

		waitSec := *timeoutSec
		if waitSec <= 0 {
			waitSec = 30
		}
		if waitSec > 60 {
			waitSec = 60
		}
		clientTimeout := time.Duration(waitSec+5) * time.Second

		sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()

		after := *afterID
		for {
			type callRes struct {
				resp *protocol.Response
				err  error
			}
			ch := make(chan callRes, 1)
			payload := protocol.BusWaitPayload{
				Channel:   *channel,
				AfterID:   after,
				TimeoutMs: waitSec * 1000,
				Limit:     *limit,
			}
			go func() {
				r, err := callBroker(protocol.MsgBusWait, payload, clientTimeout)
				ch <- callRes{resp: r, err: err}
			}()

			var resp *protocol.Response
			select {
			case <-sigCtx.Done():
				return nil
			case res := <-ch:
				if res.err != nil {
					return res.err
				}
				resp = res.resp
			}

			if *once {
				printJSON(resp.Payload)
				return nil
			}

			var pollResp protocol.BusPollResponse
			if err := json.Unmarshal(resp.Payload, &pollResp); err != nil {
				return fmt.Errorf("decode bus.wait response: %w", err)
			}
			if len(pollResp.Messages) == 0 {
				return nil
			}
			for _, msg := range pollResp.Messages {
				line, err := json.Marshal(msg)
				if err != nil {
					return err
				}
				fmt.Println(string(line))
			}
			if pollResp.LastID > after {
				after = pollResp.LastID
			} else if last := pollResp.Messages[len(pollResp.Messages)-1].ID; last > after {
				after = last
			}
		}

	case "channels", "list":
		resp, err := callBroker(protocol.MsgBusList, nil, 10*time.Second)
		if err != nil {
			return err
		}
		printJSON(resp.Payload)
		return nil

	default:
		return fmt.Errorf("unknown bus action %q (supported: pub, poll, watch, channels)", args[0])
	}
}

type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

func printUsage() {
	fmt.Print(`lockctl - fast in-sandbox gateway client for lock-ai

Usage:
  lockctl ping                                        Check broker connectivity
  lockctl info                                        Show sandbox/session metadata
  lockctl policy                                      Show effective policy summary
  lockctl web fetch [--method GET] [--raw] <url>      Policy-gated HTTP fetch (host secret masking)
  lockctl git <status|diff|patch|fetch|push> [flags]  Host-mediated git ops (credentials stay on host)
  lockctl git patch [--staged] [--export] [--raw]     Generate secret-redacted unified git patch
  lockctl export [--name dest] <path>                 Explicitly persist file out of ephemeral workspace
  lockctl emit [--kind result] [--title t] <payload>  Explicitly emit structured response to host
  lockctl tool list                                   List built-in & external-repo capabilities
  lockctl tool call <name> [json-args]                Invoke any allowed capability/plugin
  lockctl req <permission|feature|tool> [flags]       Request live permission or new feature/tool
  lockctl req status <id>                             Check status of a submitted request
  lockctl bus pub [--channel general] <msg>           Send message to sibling sessions in same sandbox
  lockctl bus poll [--channel general] [--after 0]    Read internal sandbox messages
  lockctl bus watch [--channel general] [--timeout 30] Watch live messages on internal sandbox bus
  lockctl bus channels                                List active internal bus channels
  lockctl mcp                                         Run ultra-thin 3-tool Meta-MCP stdio bridge

Environment:
  LOCKAI_BROKER      Broker endpoint (default: /run/lockai/broker.sock or vsock://2:7701)
  LOCKAI_SANDBOX_ID  Sandbox identifier (injected automatically by runtime)
  LOCKAI_SESSION_ID  Session identifier (injected automatically by runtime)
  LOCKAI_AGENT_NAME  Agent display name (injected automatically by runtime)
`)
}

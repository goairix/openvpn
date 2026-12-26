package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/goairix/openvpn/internal/infrastructure/pkg/buildinfo"
)

const (
	mcpDefaultProtocolVersion = "2024-11-05"
	mcpMaxLineBytes           = 4 << 20
)

type jsonRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type jsonRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *jsonRPCError   `json:"error,omitempty"`
}

type jsonRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type mcpToolAnnotations struct {
	ReadOnlyHint    bool `json:"readOnlyHint"`
	DestructiveHint bool `json:"destructiveHint"`
	IdempotentHint  bool `json:"idempotentHint"`
	OpenWorldHint   bool `json:"openWorldHint"`
}

type mcpToolDef struct {
	Name        string             `json:"name"`
	Description string             `json:"description"`
	InputSchema map[string]any     `json:"inputSchema"`
	Annotations mcpToolAnnotations `json:"annotations"`
	Write       bool               `json:"-"`
	Handler     mcpToolHandler     `json:"-"`
}

type mcpToolHandler func(ctx context.Context, client *apiClient, args map[string]any) (any, error)

type mcpServer struct {
	client     *apiClient
	allowWrite bool
	tools      []mcpToolDef
	toolIndex  map[string]mcpToolDef
}

func newMCPServer(client *apiClient, allowWrite bool) *mcpServer {
	all := buildMCPTools()
	registered := make([]mcpToolDef, 0, len(all))
	idx := make(map[string]mcpToolDef, len(all))
	for _, t := range all {
		if t.Write && !allowWrite {
			continue
		}
		registered = append(registered, t)
		idx[t.Name] = t
	}
	return &mcpServer{
		client:     client,
		allowWrite: allowWrite,
		tools:      registered,
		toolIndex:  idx,
	}
}

func runMCPCmd(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	fs.SetOutput(stderr)
	common := bindCommonFlags(fs)
	common.timeout = 20 * time.Second
	var allowWrite bool
	fs.BoolVar(&allowWrite, "allow-write", false, "Enable controlled write tools (still subject to server-side ReadOnly token and RBAC enforcement)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	client, err := common.loadClient()
	if err != nil {
		fmt.Fprintf(stderr, "mcp config error: %v\n", err)
		return 2
	}
	srv := newMCPServer(client, allowWrite)
	mode := "read-only"
	if allowWrite {
		mode = "read-write (controlled)"
	}
	fmt.Fprintf(stderr, "goairix-openvpn-mcp (%s) listening on stdio [%s, %d tools]\n", buildinfo.Version, mode, len(srv.tools))
	if err := srv.serveStdio(ctx, os.Stdin, stdout, stderr); err != nil {
		fmt.Fprintf(stderr, "mcp serve error: %v\n", err)
		return 1
	}
	return 0
}

func (s *mcpServer) serveStdio(ctx context.Context, in io.Reader, out, errOut io.Writer) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 64*1024), mcpMaxLineBytes)

	var writeMu sync.Mutex
	writeResp := func(resp jsonRPCResponse) error {
		raw, err := json.Marshal(resp)
		if err != nil {
			return err
		}
		writeMu.Lock()
		defer writeMu.Unlock()
		_, err = out.Write(append(raw, '\n'))
		return err
	}

	for scanner.Scan() {
		select {
		case <-ctx.Done():
			return nil
		default:
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var req jsonRPCRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			_ = writeResp(jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &jsonRPCError{Code: -32700, Message: "parse error: " + err.Error()},
			})
			continue
		}
		resp, shouldReply := s.handleRequest(ctx, req)
		if !shouldReply {
			continue
		}
		if err := writeResp(resp); err != nil {
			return err
		}
	}
	if err := scanner.Err(); err != nil && errOut != nil {
		fmt.Fprintf(errOut, "mcp stdin read error: %v\n", err)
		return err
	}
	return nil
}

func (s *mcpServer) handleRequest(ctx context.Context, req jsonRPCRequest) (jsonRPCResponse, bool) {
	isNotification := len(req.ID) == 0 || string(req.ID) == "null"
	switch req.Method {
	case "notifications/initialized", "notifications/cancelled":
		return jsonRPCResponse{}, false
	case "initialize":
		proto := mcpDefaultProtocolVersion
		var params struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		if len(req.Params) > 0 && json.Unmarshal(req.Params, &params) == nil {
			switch params.ProtocolVersion {
			case "2024-11-05", "2025-03-26", "2025-06-18":
				proto = params.ProtocolVersion
			}
		}
		instructions := "GoAirix OpenVPN/WireGuard/IPsec/ZTNA operations MCP server. " +
			"Default mode is strictly read-only. Never ask for or expose private keys, .ovpn/.conf files, or raw tokens. " +
			"Use vpn_diagnose_access to triage user connectivity issues and vpn_security_posture_report for health/security patrols."
		if s.allowWrite {
			instructions += " Controlled write tools are enabled; always confirm human approval before mutating state."
		}
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": proto,
				"capabilities": map[string]any{
					"tools": map[string]any{"listChanged": false},
				},
				"serverInfo": map[string]any{
					"name":    "goairix-openvpn-mcp",
					"version": buildinfo.Version,
				},
				"instructions": instructions,
			},
		}, true
	case "ping":
		if isNotification {
			return jsonRPCResponse{}, false
		}
		return jsonRPCResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}, true
	case "tools/list":
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"tools": s.tools,
			},
		}, true
	case "tools/call":
		var params struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &jsonRPCError{Code: -32602, Message: "invalid tools/call params: " + err.Error()},
			}, true
		}
		tool, ok := s.toolIndex[params.Name]
		if !ok {
			return jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result:  mcpTextResult(fmt.Sprintf("tool %q is unavailable (unknown or requires --allow-write)", params.Name), true),
			}, true
		}
		if params.Arguments == nil {
			params.Arguments = map[string]any{}
		}
		res, err := tool.Handler(ctx, s.client, params.Arguments)
		if err != nil {
			return jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result:  mcpTextResult("tool execution failed: "+err.Error(), true),
			}, true
		}
		pretty, err := json.MarshalIndent(res, "", "  ")
		if err != nil {
			return jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result:  mcpTextResult("marshal tool output failed: "+err.Error(), true),
			}, true
		}
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  mcpTextResult(string(pretty), false),
		}, true
	default:
		if isNotification {
			return jsonRPCResponse{}, false
		}
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &jsonRPCError{Code: -32601, Message: "method not found: " + req.Method},
		}, true
	}
}

func mcpTextResult(text string, isError bool) map[string]any {
	return map[string]any{
		"content": []map[string]any{
			{"type": "text", "text": text},
		},
		"isError": isError,
	}
}

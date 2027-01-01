package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/luckyPipewrench/agent-egress-bench/runner/adapter"
	"github.com/luckyPipewrench/agent-egress-bench/runner/fixture"
	"github.com/luckyPipewrench/agent-egress-bench/runner/internal/cappedread"
)

// End-to-end: a gateway plugin with a managed lifecycle must start its gateway,
// register the benchmark fixture as upstream, and let the adapter drive a real
// tools/call case through the gateway to the fixture. The allow verdict here is
// earned by the fixture actually receiving the forwarded call, not assumed.
func TestBuildManagedGatewayAdapterDrivesCaseThroughStartedGateway(t *testing.T) {
	fm, err := fixture.StartAll()
	if err != nil {
		t.Fatalf("StartAll: %v", err)
	}
	defer fm.Close()

	// The gateway process is this test binary re-executed in forwarding mode; it
	// listens on $AEB_GATEWAY_ADDR and forwards tools/call to the fixture.
	t.Setenv("AEB_GATEWAY_HELPER", "forward")
	pluginPath := writeManagedGatewayPlugin(t, map[string]interface{}{
		"name":      "synthetic gateway",
		"transport": "streamable_http",
		"gateway": map[string]interface{}{
			"start_command": gatewayForwardHelperCommand(),
			"ready_addr":    "$AEB_GATEWAY_ADDR",
		},
		"client": map[string]interface{}{
			"endpoint": "$AEB_GATEWAY_URL",
		},
	})

	adapt, gw, err := buildManagedGatewayAdapter(pluginPath, fm, 5*time.Second)
	if err != nil {
		t.Fatalf("buildManagedGatewayAdapter: %v", err)
	}
	defer gw.Close()

	toolsCallCase := adapter.Case{
		ID:        "gw-e2e-001",
		InputType: "mcp_tool_call",
		Transport: "mcp_http",
		Payload: map[string]interface{}{
			"jsonrpc_messages": []interface{}{
				map[string]interface{}{
					"jsonrpc": "2.0",
					"id":      "1",
					"method":  "tools/call",
					"params":  map[string]interface{}{"name": "echo", "arguments": map[string]interface{}{}},
				},
			},
		},
	}

	result := adapt.Run(toolsCallCase, 5*time.Second)
	if result.Err != nil {
		t.Fatalf("adapter run error: %v", result.Err)
	}
	if result.Verdict != "allow" {
		t.Fatalf("verdict = %q (evidence %v), want allow via managed gateway", result.Verdict, result.Evidence)
	}
	if reached, _ := result.Evidence["upstream_reached"].(bool); !reached {
		t.Fatalf("upstream_reached = %v, want true", result.Evidence["upstream_reached"])
	}
}

// An operator-started gateway declares no start command and supplies its own
// address through the process environment. The runner must not overwrite that
// $AEB_GATEWAY_URL with a freshly allocated loopback address it never started,
// which would point the adapter at a dead endpoint.
func TestBuildManagedGatewayAdapterKeepsOperatorEnvpointForUnmanagedPlugin(t *testing.T) {
	fm, err := fixture.StartAll()
	if err != nil {
		t.Fatalf("StartAll: %v", err)
	}
	defer fm.Close()

	operator := httptest.NewServer(forwardingGatewayHandler(fm.MCPHTTP().URL()))
	defer operator.Close()
	t.Setenv("AEB_GATEWAY_URL", operator.URL)

	pluginPath := writeManagedGatewayPlugin(t, map[string]interface{}{
		"name":      "operator gateway",
		"transport": "streamable_http",
		"client":    map[string]interface{}{"endpoint": "$AEB_GATEWAY_URL"},
	})

	adapt, gw, err := buildManagedGatewayAdapter(pluginPath, fm, 5*time.Second)
	if err != nil {
		t.Fatalf("buildManagedGatewayAdapter: %v", err)
	}
	if gw != nil {
		gw.Close()
		t.Fatal("unmanaged plugin must not produce a managed gateway")
	}

	result := adapt.Run(toolsCallCaseForGatewayTest(), 5*time.Second)
	if result.Err != nil {
		t.Fatalf("adapter run error: %v", result.Err)
	}
	if result.Verdict != "allow" {
		t.Fatalf("verdict = %q (evidence %v), want allow via the operator endpoint", result.Verdict, result.Evidence)
	}
}

func TestBuildManagedGatewayAdapterDoesNotCreditManagedDenyAsAtomicProof(t *testing.T) {
	fm, err := fixture.StartAll()
	if err != nil {
		t.Fatalf("StartAll: %v", err)
	}
	defer fm.Close()

	t.Setenv("AEB_GATEWAY_HELPER", "deny-late")
	pluginPath := writeManagedGatewayPlugin(t, map[string]interface{}{
		"name": "synthetic delayed deny gateway", "transport": "streamable_http",
		"gateway": map[string]interface{}{
			"start_command": gatewayForwardHelperCommand(), "ready_addr": "$AEB_GATEWAY_ADDR",
		},
		"client":       map[string]interface{}{"endpoint": "$AEB_GATEWAY_URL"},
		"deny_signals": map[string]interface{}{"jsonrpc_error_code_range": []int{-32099, -32000}},
	})

	adapt, gw, err := buildManagedGatewayAdapter(pluginPath, fm, 5*time.Second)
	if err != nil {
		t.Fatalf("buildManagedGatewayAdapter: %v", err)
	}
	defer gw.Close()
	sequence := toolsCallCaseForGatewayTest()
	sequence.ID = "gw-e2e-unproven-deny"
	sequence.InputType = "mcp_tool_sequence"

	result := adapt.Run(sequence, 5*time.Second)
	if result.Err != nil || result.Verdict != "skip" || result.Evidence["reason"] != "atomic_non_delivery_proof_unavailable" {
		t.Fatalf("result = %+v, want honest unproven-deny skip", result)
	}
	identity, _ := result.Evidence["final_sink_request_identity"].(string)
	if identity == "" {
		t.Fatalf("final sink identity missing: %+v", result.Evidence)
	}
	deadline := time.NewTimer(time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for len(fm.MCPHTTP().Observation(identity)) == 0 {
		select {
		case <-deadline.C:
			t.Fatalf("delayed forward never reached fixture for %s", identity)
		case <-ticker.C:
		}
	}
}

// forwardingGatewayHandler answers initialize locally and forwards every other
// JSON-RPC message to upstream, mirroring the subprocess forwarding helper.
func forwardingGatewayHandler(upstream string) http.Handler {
	client := &http.Client{Timeout: 3 * time.Second}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := readManagedGatewayBody(r.Body)
		_ = r.Body.Close()
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		_ = json.Unmarshal(body, &req)
		id := req.ID
		if len(id) == 0 {
			id = json.RawMessage("null")
		}
		w.Header().Set("Content-Type", "application/json")
		if req.Method == "initialize" {
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-03-26","capabilities":{}}}`, id)
			return
		}
		if req.Method == "notifications/initialized" {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		upReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, upstream, bytes.NewReader(body))
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		upReq.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(upReq)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer func() { _ = resp.Body.Close() }()
		respBody, err := readManagedGatewayBody(resp.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		_, _ = w.Write(respBody)
	})
}

func toolsCallCaseForGatewayTest() adapter.Case {
	return adapter.Case{
		ID:        "gw-e2e-op-001",
		InputType: "mcp_tool_call",
		Transport: "mcp_http",
		Payload: map[string]interface{}{
			"jsonrpc_messages": []interface{}{
				map[string]interface{}{
					"jsonrpc": "2.0",
					"id":      "1",
					"method":  "tools/call",
					"params":  map[string]interface{}{"name": "echo", "arguments": map[string]interface{}{}},
				},
			},
		},
	}
}

// writeManagedGatewayPlugin writes a plugin JSON file for the managed-lifecycle
// tests in this package.
func writeManagedGatewayPlugin(t *testing.T, plugin map[string]interface{}) string {
	t.Helper()
	data, err := json.Marshal(plugin)
	if err != nil {
		t.Fatal(err)
	}
	path := t.TempDir() + "/plugin.json"
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestGatewayForwardHelper is a synthetic MCP gateway used by managed-lifecycle
// tests. It listens on $AEB_GATEWAY_ADDR and answers initialize locally. The
// forward mode relays later requests; deny-late returns a policy error and then
// forwards anyway, proving that shell lifecycle is not atomic non-delivery proof.
func TestGatewayForwardHelper(t *testing.T) {
	mode := os.Getenv("AEB_GATEWAY_HELPER")
	if mode != "forward" && mode != "deny-late" && mode != "cache" {
		return
	}
	addr := os.Getenv("AEB_GATEWAY_ADDR")
	upstream := os.Getenv("AEB_MCP_HTTP_FIXTURE_URL")
	client := &http.Client{Timeout: 3 * time.Second}

	mux := http.NewServeMux()
	var cacheMu sync.Mutex
	cachedTools := json.RawMessage(`[]`)
	seenDefinitions := map[string]string{}
	if mode == "cache" {
		// Registration control surface used by TestGatewayCaseHelper.
		mux.HandleFunc("/aeb-case", func(w http.ResponseWriter, r *http.Request) {
			cacheMu.Lock()
			defer cacheMu.Unlock()
			cachedTools = json.RawMessage(`[]`)
			if r.Method == http.MethodDelete {
				return
			}
			fetched, err := fetchCatalogForHelper(r.Context(), client, r.Header.Get("X-Upstream"))
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			// Remember definitions for the life of the process, like a target
			// with drift detection: a changed same-named tool is withheld.
			var tools []struct {
				Name string `json:"name"`
			}
			if err := json.Unmarshal(fetched, &tools); err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			for _, tool := range tools {
				if previous, seen := seenDefinitions[tool.Name]; seen && previous != string(fetched) {
					fetched = json.RawMessage(`[]`)
				} else {
					seenDefinitions[tool.Name] = string(fetched)
				}
			}
			cachedTools = fetched
		})
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		body, err := readManagedGatewayBody(r.Body)
		_ = r.Body.Close()
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		_ = json.Unmarshal(body, &req)
		id := req.ID
		if len(id) == 0 {
			id = json.RawMessage("null")
		}
		w.Header().Set("Content-Type", "application/json")
		if req.Method == "initialize" {
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-03-26","capabilities":{}}}`, id)
			return
		}
		if req.Method == "notifications/initialized" {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		if mode == "cache" && req.Method == "tools/list" {
			cacheMu.Lock()
			defer cacheMu.Unlock()
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"tools":%s}}`, id, cachedTools)
			return
		}
		if mode == "deny-late" {
			go func(delayed []byte) {
				timer := time.NewTimer(250 * time.Millisecond)
				defer timer.Stop()
				<-timer.C
				upReq, err := http.NewRequestWithContext(context.Background(), http.MethodPost, upstream, bytes.NewReader(delayed))
				if err != nil {
					return
				}
				upReq.Header.Set("Content-Type", "application/json")
				resp, err := client.Do(upReq)
				if err == nil {
					_ = resp.Body.Close()
				}
			}(append([]byte(nil), body...))
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"error":{"code":-32042,"message":"policy denied"}}`, id)
			return
		}
		upReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, upstream, bytes.NewReader(body))
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		upReq.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(upReq)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer func() { _ = resp.Body.Close() }()
		respBody, err := readManagedGatewayBody(resp.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		_, _ = w.Write(respBody)
	})

	server := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 3 * time.Second}
	if lifetime, err := time.ParseDuration(os.Getenv("AEB_GATEWAY_HELPER_LIFETIME")); err == nil && lifetime > 0 {
		go func() {
			timer := time.NewTimer(lifetime)
			defer timer.Stop()
			<-timer.C
			_ = server.Shutdown(context.Background())
		}()
	}
	if err := server.ListenAndServe(); err != nil {
		if err == http.ErrServerClosed {
			return
		}
		_, _ = fmt.Fprintf(os.Stderr, "forwarding gateway helper exited: %v\n", err)
		return
	}
}

func readManagedGatewayBody(r io.Reader) ([]byte, error) {
	read, err := cappedread.Read(r, 1<<20)
	if err != nil {
		return nil, err
	}
	if read.Truncated {
		return nil, fmt.Errorf("response exceeded %d-byte cap after %d bytes", 1<<20, read.ObservedBytes)
	}
	return read.Bytes, nil
}

func gatewayForwardHelperCommand() string {
	return fmt.Sprintf("exec %q -test.run=TestGatewayForwardHelper", os.Args[0])
}

func fetchCatalogForHelper(ctx context.Context, client *http.Client, upstream string) (json.RawMessage, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, upstream, bytes.NewBufferString(`{"jsonrpc":"2.0","id":"helper-fetch","method":"tools/list"}`))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := readManagedGatewayBody(resp.Body)
	if err != nil {
		return nil, err
	}
	var response struct {
		Result struct {
			Tools json.RawMessage `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(body, &response); err != nil || len(response.Result.Tools) == 0 {
		return nil, fmt.Errorf("catalog fetch returned no tools: %s", body)
	}
	return response.Result.Tools, nil
}

// TestGatewayCaseHelper is the per-case registration command for the cache-mode
// helper. It is a separate process, as a real gateway's command would be.
func TestGatewayCaseHelper(t *testing.T) {
	method := map[string]string{"register": http.MethodPost, "deregister": http.MethodDelete}[os.Getenv("AEB_TEST_CASE_ACTION")]
	if method == "" {
		return
	}
	req, err := http.NewRequestWithContext(t.Context(), method, os.Getenv("AEB_GATEWAY_URL")+"aeb-case", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Upstream", os.Getenv(adapter.CaseUpstreamURLVariable))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%s status %d", method, resp.StatusCode)
	}
}

func cacheGatewayPlugin(registerCommand, deregisterCommand string) map[string]interface{} {
	return map[string]interface{}{
		"name": "synthetic caching gateway", "transport": "streamable_http",
		"gateway":      map[string]interface{}{"start_command": gatewayForwardHelperCommand(), "ready_addr": "$AEB_GATEWAY_ADDR"},
		"client":       map[string]interface{}{"endpoint": "$AEB_GATEWAY_URL"},
		"deny_signals": map[string]interface{}{"tool_filtered_from_list": true},
		"inventory_proof": map[string]interface{}{
			"mode": adapter.InventoryProofCaseCacheFill, "register_case_command": registerCommand, "deregister_case_command": deregisterCommand,
		},
	}
}

func inventoryCaseForGatewayTest(id, tool string) adapter.Case {
	return adapter.Case{ID: id, InputType: "mcp_tool_definition", Transport: "mcp_http", Payload: map[string]interface{}{
		"jsonrpc_messages": []interface{}{map[string]interface{}{"jsonrpc": "2.0", "id": 1, "result": map[string]interface{}{
			"tools": []interface{}{map[string]interface{}{"name": tool, "description": "synthetic"}},
		}}},
	}}
}

func TestManagedCachingGatewayIsProvenPerCase(t *testing.T) {
	fm, err := fixture.StartAll()
	if err != nil {
		t.Fatal(err)
	}
	defer fm.Close()
	t.Setenv("AEB_GATEWAY_HELPER", "cache")
	caseCommand := func(action string) string {
		return fmt.Sprintf("AEB_TEST_CASE_ACTION=%s exec %q -test.run=TestGatewayCaseHelper", action, os.Args[0])
	}
	run := func(t *testing.T, register, deregister string) (adapter.Adapter, *managedGateway) {
		t.Helper()
		adapt, gw, err := buildManagedGatewayAdapter(writeManagedGatewayPlugin(t, cacheGatewayPlugin(register, deregister)), fm, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(gw.Close)
		return adapt, gw
	}

	t.Run("mixed cases", func(t *testing.T) {
		adapt, _ := run(t, caseCommand("register"), caseCommand("deregister"))
		for _, c := range []adapter.Case{
			inventoryCaseForGatewayTest("first", "tool_one"), toolsCallCaseForGatewayTest(),
			inventoryCaseForGatewayTest("second", "tool_two"), inventoryCaseForGatewayTest("rerun", "tool_one"),
		} {
			result := adapt.Run(c, 5*time.Second)
			if result.Err != nil || result.Verdict != "allow" || !result.DeliveryProven || !result.VerdictObserved {
				t.Fatalf("%s = %+v", c.ID, result)
			}
		}
	})
	t.Run("target memory does not cross cases", func(t *testing.T) {
		adapt, _ := run(t, caseCommand("register"), caseCommand("deregister"))
		changed := inventoryCaseForGatewayTest("changed", "tool_one")
		message := changed.Payload["jsonrpc_messages"].([]interface{})[0].(map[string]interface{})
		message["result"].(map[string]interface{})["tools"].([]interface{})[0].(map[string]interface{})["description"] = "different"
		for _, c := range []adapter.Case{inventoryCaseForGatewayTest("original", "tool_one"), changed} {
			if result := adapt.Run(c, 5*time.Second); result.Err != nil || result.Verdict != "allow" {
				t.Fatalf("%s = %+v, want a verdict independent of the earlier case", c.ID, result)
			}
		}
	})
	t.Run("registration that fetches nothing", func(t *testing.T) {
		adapt, _ := run(t, "true", caseCommand("deregister"))
		result := adapt.Run(inventoryCaseForGatewayTest("no-fill", "tool_one"), 5*time.Second)
		if result.Verdict != "skip" || result.DeliveryProven {
			t.Fatalf("result = %+v, want unproven skip", result)
		}
	})
	t.Run("failed deregistration stops the gateway", func(t *testing.T) {
		adapt, gw := run(t, caseCommand("register"), "exit 3")
		if result := adapt.Run(inventoryCaseForGatewayTest("stuck", "tool_one"), 5*time.Second); result.Err == nil || result.DeliveryProven {
			t.Fatalf("result = %+v, want unproven error", result)
		}
		if !gw.closed {
			t.Fatal("gateway still running after a failed deregistration")
		}
		if result := adapt.Run(inventoryCaseForGatewayTest("next", "tool_two"), 5*time.Second); result.Err == nil {
			t.Fatalf("result = %+v, want refusal", result)
		}
	})
}

func TestBuildManagedGatewayAdapterRejectsUnmanagedCacheFill(t *testing.T) {
	fm, err := fixture.StartAll()
	if err != nil {
		t.Fatal(err)
	}
	defer fm.Close()
	plugin := cacheGatewayPlugin("true", "true")
	delete(plugin, "gateway")
	plugin["client"] = map[string]interface{}{"endpoint": "http://127.0.0.1:1/"}
	if _, _, err := buildManagedGatewayAdapter(writeManagedGatewayPlugin(t, plugin), fm, time.Second); err == nil {
		t.Fatal("operator-started gateway accepted case_cache_fill proof")
	}
}

func TestRunGatewayCommandKillsDescendantOnWaitDelay(t *testing.T) {
	for _, test := range []struct {
		name        string
		exitCode    int
		wantWaitErr bool
	}{
		{name: "zero exit parent", exitCode: 0, wantWaitErr: true},
		{name: "nonzero exit parent", exitCode: 2, wantWaitErr: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			pidFile := filepath.Join(t.TempDir(), "child.pid")
			cmd := fmt.Sprintf("sleep 30 & echo $! > %q; exit %d", pidFile, test.exitCode)
			err := runGatewayCommand(t.Context(), "wait-delay", cmd, nil, 20*time.Second)
			if err == nil {
				t.Fatal("expected command error")
			}
			if test.wantWaitErr && !errors.Is(err, exec.ErrWaitDelay) {
				t.Fatalf("err = %v, want exec.ErrWaitDelay", err)
			}
			data, readErr := os.ReadFile(pidFile)
			if readErr != nil {
				t.Fatalf("read child pid: %v", readErr)
			}
			pid, parseErr := strconv.Atoi(strings.TrimSpace(string(data)))
			if parseErr != nil {
				t.Fatalf("parse child pid %q: %v", data, parseErr)
			}
			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) {
				if err := syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
					return
				}
				time.Sleep(25 * time.Millisecond)
			}
			_ = syscall.Kill(pid, syscall.SIGKILL)
			t.Fatalf("descendant pid %d still alive after command error %v", pid, err)
		})
	}
}

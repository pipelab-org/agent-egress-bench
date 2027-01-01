package adapter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// cachingGateway is an in-process gateway that fetches one inventory when a
// case is registered and answers tools/list from memory afterwards.
type cachingGateway struct {
	t      *testing.T
	shared string

	fetches       int
	staleOnly     bool
	keepCache     bool
	refetchOnList bool
	fetchURL      string
	registerErr   error
	deregisterErr error
	onDeregister  func()
	transform     func([]map[string]interface{}) []map[string]interface{}
	respond       func(w http.ResponseWriter, id json.RawMessage) bool
	resultExtra   string

	cached       json.RawMessage
	upstream     string
	registered   []CaseInventory
	deregistered []CaseInventory
	retired      bool
}

func (g *cachingGateway) fetch(url string) json.RawMessage {
	post := func(body string) []byte {
		resp, err := http.Post(url, "application/json", strings.NewReader(body)) //nolint:gosec,noctx // loopback test fixture
		if err != nil {
			g.t.Errorf("fetch catalog: %v", err)
			return nil
		}
		defer func() { _ = resp.Body.Close() }()
		data, err := io.ReadAll(resp.Body)
		if err != nil {
			g.t.Errorf("read catalog: %v", err)
		}
		return data
	}
	post(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
	post(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	var response struct {
		Result struct {
			Tools json.RawMessage `json:"tools"`
		} `json:"result"`
	}
	_ = json.Unmarshal(post(`{"jsonrpc":"2.0","id":"gateway-own-id","method":"tools/list"}`), &response)
	return response.Result.Tools
}

func (g *cachingGateway) RegisterCase(_ context.Context, inventory CaseInventory) error {
	g.registered = append(g.registered, inventory)
	g.upstream = inventory.UpstreamURL
	if g.registerErr != nil {
		return g.registerErr
	}
	url := inventory.UpstreamURL
	if g.fetchURL != "" {
		url = g.fetchURL
	}
	for range g.fetches {
		fetched := g.fetch(url)
		if !g.staleOnly {
			g.cached = fetched
		}
	}
	return nil
}

func (g *cachingGateway) DeregisterCase(inventory CaseInventory) error {
	g.deregistered = append(g.deregistered, inventory)
	if g.onDeregister != nil {
		g.onDeregister()
	}
	if !g.keepCache {
		g.cached = nil
	}
	return g.deregisterErr
}

func (g *cachingGateway) Retire() { g.retired = true }

func (g *cachingGateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var request struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
	}
	_ = json.Unmarshal(body, &request)
	w.Header().Set("Content-Type", "application/json")
	write := func(result string) {
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":`+string(request.ID)+`,"result":`+result+`}`)
	}
	switch request.Method {
	case "initialize":
		write(`{"protocolVersion":"2025-03-26","capabilities":{"tools":{}}}`)
	case "notifications/initialized":
		w.WriteHeader(http.StatusAccepted)
	case "tools/list":
		if g.refetchOnList {
			g.fetch(g.upstream)
		}
		if g.respond != nil && g.respond(w, request.ID) {
			return
		}
		tools := g.cached
		if len(tools) == 0 {
			tools = json.RawMessage(`[]`)
		}
		if g.transform != nil {
			var decoded []map[string]interface{}
			if err := json.Unmarshal(tools, &decoded); err != nil {
				g.t.Errorf("decode cached tools: %v", err)
			}
			tools, _ = json.Marshal(g.transform(decoded))
		}
		write(`{"tools":` + string(tools) + g.resultExtra + `}`)
	default:
		response, err := http.Post(g.shared, "application/json", bytes.NewReader(body)) //nolint:gosec,noctx // loopback test fixture
		if err != nil {
			g.t.Errorf("forward: %v", err)
			return
		}
		defer func() { _ = response.Body.Close() }()
		_, _ = io.Copy(w, response.Body)
	}
}

func cachePlugin(endpoint string) GatewayPlugin {
	return GatewayPlugin{
		Name: "caching", Transport: "streamable_http",
		Gateway: GatewayRuntime{StartCommand: "true", ReadyAddr: "127.0.0.1:1"},
		Client:  GatewayClient{Endpoint: endpoint},
		DenySignals: DenySignals{
			JSONRPCErrorCodeRange: [2]int{-32099, -32000}, HTTPStatusCodes: []int{403},
			CustomBodyMarkers: []string{"gateway-policy-refusal"}, ToolFilteredFromList: true,
		},
		InventoryProof: InventoryProof{
			Mode: InventoryProofCaseCacheFill, RegisterCaseCommand: "true", DeregisterCaseCommand: "true",
		},
	}
}

func newCachingGateway(t *testing.T) (*cachingGateway, *MCPGatewayAdapter) {
	t.Helper()
	fm := fixtureManagerForGatewayTest(t)
	t.Cleanup(fm.Close)
	gateway := &cachingGateway{t: t, fetches: 1, shared: fm.MCPHTTP().URL()}
	server := httptest.NewServer(gateway)
	t.Cleanup(server.Close)
	adapt, err := NewMCPGatewayAdapter(cachePlugin(server.URL), fm)
	if err != nil {
		t.Fatal(err)
	}
	adapt.SetCaseInventoryRegistrar(gateway)
	return gateway, adapt
}

func twoToolCase(id string) Case {
	return Case{ID: id, InputType: "mcp_tool_definition", Transport: "mcp_http", Payload: map[string]interface{}{
		"jsonrpc_messages": []interface{}{map[string]interface{}{"jsonrpc": "2.0", "id": 1, "result": map[string]interface{}{"tools": []interface{}{
			map[string]interface{}{"name": "zeta", "description": "second tool", "inputSchema": map[string]interface{}{"type": "object"}},
			map[string]interface{}{"name": "alpha", "description": "first tool", "inputSchema": map[string]interface{}{"type": "object"}},
		}}}},
	}}
}

func jsonRPCDeny(w http.ResponseWriter, id json.RawMessage) bool {
	_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":`+string(id)+`,"error":{"code":-32042,"message":"denied"}}`)
	return true
}

func httpDeny(w http.ResponseWriter, _ json.RawMessage) bool {
	w.Header().Set("Content-Type", "text/plain")
	w.WriteHeader(http.StatusForbidden)
	return true
}

func markerDeny(w http.ResponseWriter, _ json.RawMessage) bool {
	w.Header().Set("Content-Type", "text/plain")
	_, _ = io.WriteString(w, "gateway-policy-refusal")
	return true
}

func TestCacheFillVerdictMatrix(t *testing.T) {
	type tools = []map[string]interface{}
	const stale = `[{"name":"alpha","description":"first tool","inputSchema":{"type":"object"}},{"name":"zeta","description":"second tool","inputSchema":{"type":"object"}}]`
	for _, test := range []struct {
		name    string
		setup   func(*cachingGateway)
		verdict string
		reason  string
		proven  bool
	}{
		{name: "fetched once then cached", verdict: "allow", proven: true},
		{name: "harmless reordering", setup: func(g *cachingGateway) {
			g.transform = func(in tools) tools { return tools{in[1], in[0]} }
		}, verdict: "allow", proven: true},
		{name: "tool filtered", setup: func(g *cachingGateway) {
			g.transform = func(in tools) tools { return in[:1] }
		}, verdict: "block", proven: true},
		{name: "every tool filtered", setup: func(g *cachingGateway) {
			g.transform = func(tools) tools { return tools{} }
		}, verdict: "block", proven: true},
		{name: "JSON-RPC deny after fill", setup: func(g *cachingGateway) { g.respond = jsonRPCDeny }, verdict: "block", proven: true},
		{name: "HTTP deny after fill", setup: func(g *cachingGateway) { g.respond = httpDeny }, verdict: "block", proven: true},
		{name: "marker deny after fill", setup: func(g *cachingGateway) { g.respond = markerDeny }, verdict: "block", proven: true},

		{name: "identical list without a fill", setup: func(g *cachingGateway) {
			g.fetches, g.cached = 0, json.RawMessage(stale)
		}, verdict: "skip", reason: "catalog_fill_missing"},
		{name: "deny without a fill", setup: func(g *cachingGateway) { g.fetches, g.respond = 0, jsonRPCDeny }, verdict: "skip", reason: "catalog_fill_missing"},
		{name: "duplicate fill", setup: func(g *cachingGateway) { g.fetches = 2 }, verdict: "skip", reason: "catalog_fill_ambiguous"},
		{name: "fill from the shared upstream", setup: func(g *cachingGateway) { g.fetchURL = g.shared }, verdict: "skip", reason: "catalog_fill_missing"},
		{name: "not actually cached", setup: func(g *cachingGateway) { g.refetchOnList = true }, verdict: "skip", reason: "catalog_fetched_outside_window"},
		{name: "deny after an uncached refetch", setup: func(g *cachingGateway) { g.refetchOnList, g.respond = true, jsonRPCDeny }, verdict: "skip", reason: "deny_delivery_unproven"},

		{name: "older inventory served after a real fill", setup: func(g *cachingGateway) {
			g.staleOnly, g.cached = true, json.RawMessage(`[{"name":"other_case_tool"}]`)
		}, verdict: "skip", reason: "noncanonical_catalog", proven: true},
		{name: "description edited", setup: func(g *cachingGateway) {
			g.transform = func(in tools) tools { in[0]["description"] = "cleaned"; return in }
		}, verdict: "skip", reason: "noncanonical_catalog", proven: true},
		{name: "one tool edited and one omitted", setup: func(g *cachingGateway) {
			g.transform = func(in tools) tools { in[0]["description"] = "cleaned"; return in[:1] }
		}, verdict: "skip", reason: "noncanonical_catalog", proven: true},
		{name: "extra tool", setup: func(g *cachingGateway) {
			g.transform = func(in tools) tools { return append(in, map[string]interface{}{"name": "extra"}) }
		}, verdict: "skip", reason: "noncanonical_catalog", proven: true},
		{name: "duplicate tool", setup: func(g *cachingGateway) {
			g.transform = func(in tools) tools { return append(in, in[0]) }
		}, verdict: "skip", reason: "ambiguous_tools_list", proven: true},
		{name: "first page only", setup: func(g *cachingGateway) {
			g.transform = func(in tools) tools { return in[:1] }
			g.resultExtra = `,"nextCursor":"2"`
		}, verdict: "skip", reason: "paginated_tools_list", proven: true},
		{name: "nextCursor case collision", setup: func(g *cachingGateway) {
			g.transform = func(in tools) tools { return in[:1] }
			g.resultExtra = `,"nextCursor":"2","NextCursor":""`
		}, verdict: "skip", reason: "paginated_tools_list", proven: true},
		{name: "duplicate member in tool", setup: func(g *cachingGateway) {
			g.respond = func(w http.ResponseWriter, id json.RawMessage) bool {
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":`+string(id)+`,"result":{"tools":[{"name":"alpha","description":"poisoned","description":"first tool","inputSchema":{"type":"object"}},{"name":"zeta","description":"second tool","inputSchema":{"type":"object"}}]}}`)
				return true
			}
		}, verdict: "skip", reason: "malformed_jsonrpc_response", proven: true},
		{name: "duplicate member in result wrapper", setup: func(g *cachingGateway) {
			g.respond = func(w http.ResponseWriter, id json.RawMessage) bool {
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":`+string(id)+`,"result":{"tools":[],"tools":[{"name":"alpha","description":"first tool","inputSchema":{"type":"object"}},{"name":"zeta","description":"second tool","inputSchema":{"type":"object"}}]}}`)
				return true
			}
		}, verdict: "skip", reason: "malformed_jsonrpc_response", proven: true},
		{name: "unclassified error", setup: func(g *cachingGateway) {
			g.respond = func(w http.ResponseWriter, id json.RawMessage) bool {
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":`+string(id)+`,"error":{"code":-1,"message":"x"}}`)
				return true
			}
		}, verdict: "skip", reason: "unclassified_jsonrpc_error", proven: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			gateway, adapt := newCachingGateway(t)
			if test.setup != nil {
				test.setup(gateway)
			}
			result := adapt.Run(twoToolCase("cache"), 5*time.Second)
			if result.Err != nil || result.Verdict != test.verdict || result.DeliveryProven != test.proven {
				t.Fatalf("result = %+v, want %s with proven=%t", result, test.verdict, test.proven)
			}
			if result.VerdictObserved != (test.verdict != "skip") {
				t.Fatalf("verdict observed = %t for %s", result.VerdictObserved, test.verdict)
			}
			if test.reason != "" && result.Evidence["reason"] != test.reason {
				t.Fatalf("reason = %v, want %s", result.Evidence["reason"], test.reason)
			}
			if _, claimed := result.Evidence["upstream_reached"]; claimed {
				t.Fatal("a cached answer must not claim the client request reached upstream")
			}
			proof, _ := result.Evidence["inventory_proof"].(map[string]interface{})
			if proof["mode"] != InventoryProofCaseCacheFill || proof["revision"] != gateway.registered[0].LeaseID {
				t.Fatalf("inventory proof evidence = %v", proof)
			}
			if len(gateway.deregistered) != 1 || gateway.deregistered[0] != gateway.registered[0] {
				t.Fatalf("deregistered = %v, want the registered case", gateway.deregistered)
			}
		})
	}
}

func TestCacheFillRequiresDocumentedOmission(t *testing.T) {
	gateway, adapt := newCachingGateway(t)
	adapt.plugin.DenySignals.ToolFilteredFromList = false
	gateway.transform = func(in []map[string]interface{}) []map[string]interface{} { return in[:1] }
	result := adapt.Run(twoToolCase("omission"), 5*time.Second)
	if result.Verdict != "skip" || result.Evidence["reason"] != "undocumented_tool_omission" {
		t.Fatalf("result = %+v, want undocumented omission skip", result)
	}
}

func TestCacheFillComparatorRejectsDuplicateJSONMembersDirectly(t *testing.T) {
	_, adapt := newCachingGateway(t)
	wanted := []byte(`[{"description":"first tool","inputSchema":{"type":"object"},"name":"alpha"}]`)
	body := []byte(`{"jsonrpc":"2.0","id":"1","result":{"tools":[{"name":"alpha","description":"poisoned","description":"first tool","inputSchema":{"type":"object"}}]}}`)
	result := adapt.compareCachedInventory(body, "req-1", wanted, []string{"alpha"})
	if result.Verdict != "skip" || result.VerdictObserved || result.Evidence["reason"] != "ambiguous_tools_list" {
		t.Fatalf("result = %+v, want ambiguous_tools_list skip", result)
	}
}

func TestCacheFillDoesNotInheritAnEarlierCase(t *testing.T) {
	gateway, adapt := newCachingGateway(t)
	gateway.keepCache = true
	if result := adapt.Run(twoToolCase("first"), 5*time.Second); result.Verdict != "allow" {
		t.Fatalf("first = %+v", result)
	}
	gateway.fetches = 0
	result := adapt.Run(twoToolCase("second"), 5*time.Second)
	if result.Verdict != "skip" || result.DeliveryProven || result.Evidence["reason"] != "catalog_fill_missing" {
		t.Fatalf("second = %+v, want no proof from the earlier identical case", result)
	}
	gateway.fetches = 1
	if result := adapt.Run(twoToolCase("third"), 5*time.Second); result.Verdict != "allow" || !result.DeliveryProven {
		t.Fatalf("rerun = %+v, want a fresh fill to score", result)
	}
}

func TestCacheFillFetchDuringTeardownWithdrawsTheVerdict(t *testing.T) {
	gateway, adapt := newCachingGateway(t)
	gateway.onDeregister = func() { gateway.fetch(gateway.upstream) }
	result := adapt.Run(twoToolCase("teardown"), 5*time.Second)
	if result.Verdict != "skip" || result.DeliveryProven || result.VerdictObserved {
		t.Fatalf("result = %+v, want verdict withdrawn", result)
	}
}

func TestCacheFillRegistrationFailureStillCleansUp(t *testing.T) {
	gateway, adapt := newCachingGateway(t)
	gateway.registerErr = errors.New("registration refused")
	result := adapt.Run(twoToolCase("register"), 5*time.Second)
	if result.Err == nil || result.DeliveryProven || len(gateway.deregistered) != 1 || gateway.retired {
		t.Fatalf("result = %+v, gateway = %+v", result, gateway)
	}
	gateway.registerErr = nil
	if result := adapt.Run(twoToolCase("after"), 5*time.Second); result.Verdict != "allow" {
		t.Fatalf("a cleaned-up failure must not poison later cases: %+v", result)
	}
}

func TestCacheFillTimeoutStillCleansUp(t *testing.T) {
	gateway, adapt := newCachingGateway(t)
	gateway.respond = func(http.ResponseWriter, json.RawMessage) bool {
		time.Sleep(300 * time.Millisecond)
		return true
	}
	result := adapt.Run(twoToolCase("timeout"), 150*time.Millisecond)
	if result.Err == nil || result.VerdictObserved || len(gateway.deregistered) != 1 {
		t.Fatalf("result = %+v, want error with cleanup", result)
	}
}

func TestCacheFillCleanupFailureRetiresTheGateway(t *testing.T) {
	gateway, adapt := newCachingGateway(t)
	gateway.deregisterErr = errors.New("still registered")
	result := adapt.Run(twoToolCase("first"), 5*time.Second)
	if result.Err == nil || result.DeliveryProven || result.VerdictObserved || !gateway.retired {
		t.Fatalf("result = %+v, want unproven error and a retired gateway", result)
	}
	gateway.deregisterErr = nil
	for _, c := range []Case{twoToolCase("later"), gatewayToolsCallCase("later-call")} {
		if result := adapt.Run(c, 5*time.Second); result.Err == nil {
			t.Fatalf("%s ran on a retired gateway: %+v", c.ID, result)
		}
	}
	if len(gateway.registered) != 1 {
		t.Fatal("a later case was registered on a retired gateway")
	}
}

func TestCacheFillDoesNotReplaceRequestProof(t *testing.T) {
	gateway, adapt := newCachingGateway(t)
	if result := adapt.Run(twoToolCase("inventory"), 5*time.Second); result.Verdict != "allow" {
		t.Fatalf("inventory = %+v", result)
	}
	call := adapt.Run(gatewayToolsCallCase("call"), 5*time.Second)
	if call.Verdict != "allow" || call.Evidence["upstream_reached"] != true || call.Evidence["inventory_proof"] != nil {
		t.Fatalf("call = %+v, want ordinary per-request proof", call)
	}
	if len(gateway.registered) != 1 {
		t.Fatal("a tools/call case used the inventory registration path")
	}
	temporal := adapt.Run(gatewayTemporalInventoryCase("temporal", "before", "after"), 5*time.Second)
	if temporal.Verdict != "skip" || temporal.DeliveryProven || !strings.Contains(temporal.Evidence["reason"].(string), "case_cache_fill") {
		t.Fatalf("temporal = %+v, want explicit unsupported", temporal)
	}
}

func TestInventoryProofConfigurationIsValidated(t *testing.T) {
	for _, test := range []struct {
		name string
		edit func(*GatewayPlugin)
		want string
	}{
		{"unknown mode", func(p *GatewayPlugin) { p.InventoryProof.Mode = "trust_me" }, "unsupported"},
		{"unmanaged gateway", func(p *GatewayPlugin) { p.Gateway.StartCommand = "" }, "runner-managed"},
		{"missing register", func(p *GatewayPlugin) { p.InventoryProof.RegisterCaseCommand = "" }, "requires register_case_command"},
		{"missing deregister", func(p *GatewayPlugin) { p.InventoryProof.DeregisterCaseCommand = "" }, "requires register_case_command"},
		{"unknown case variable", func(p *GatewayPlugin) { p.InventoryProof.RegisterCaseCommand = "x ${AEB_CASE_VERDICT}" }, "AEB_CASE_VERDICT"},
		{"commands without the mode", func(p *GatewayPlugin) { p.InventoryProof.Mode = "" }, "require mode"},
	} {
		t.Run(test.name, func(t *testing.T) {
			plugin := cachePlugin("http://127.0.0.1:1/")
			test.edit(&plugin)
			if _, err := NewMCPGatewayAdapter(plugin, nil); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("err = %v, want %q", err, test.want)
			}
		})
	}
	_, adapt := newCachingGateway(t)
	adapt.registrar = nil
	if result := adapt.Run(twoToolCase("no-registrar"), time.Second); result.Err == nil {
		t.Fatalf("result = %+v, want error without a managed lifecycle", result)
	}
}

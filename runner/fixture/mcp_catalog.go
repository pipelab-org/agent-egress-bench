package fixture

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
)

// mcpCatalogPathPrefix is the fixture path under which each case's private
// catalog endpoint lives. The opaque endpoint segment is the whole capability:
// a gateway can only reach it after this case registered it.
const mcpCatalogPathPrefix = "/case-catalog/"

// MCPCatalogLease is one case's immutable upstream tool inventory, served from
// an endpoint no other case uses. It records what the fixture actually served,
// so a gateway that answers from its own cache can still be tied to a fetch of
// this case's inventory.
type MCPCatalogLease struct {
	owner    *MCPHTTPFixture
	endpoint string
	revision string
	digest   string
	tools    json.RawMessage

	mu       sync.Mutex
	state    catalogWindow
	inflight sync.WaitGroup
	handlers sync.WaitGroup
	arrivals int
	fills    int
	late     int
	failure  string
}

type catalogWindow int

const (
	catalogWindowPending catalogWindow = iota
	catalogWindowOpen
	catalogWindowClosed
)

// MCPCatalogProof is the fixture-side record of one case's catalog fill. It
// proves the fixture finished writing the response. It cannot prove that the
// peer parsed it.
type MCPCatalogProof struct {
	Endpoint      string
	Revision      string
	CatalogSHA256 string
	Arrivals      int
	Fills         int
	Late          int
	// Reason is empty only when exactly one fill satisfied the contract.
	Reason string
}

// Valid reports whether the case has exactly one successful catalog fill and no
// other tools/list traffic on its endpoint.
func (p MCPCatalogProof) Valid() bool { return p.Reason == "" }

// duplicateCatalogJSONMember reports the first object member name that appears
// more than once in the same object anywhere in data.
func duplicateCatalogJSONMember(data []byte) (string, bool) {
	type frame struct {
		object    bool
		expectKey bool
		names     map[string]struct{}
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var stack []*frame
	for {
		token, err := decoder.Token()
		if err != nil {
			return "", false
		}
		if delim, ok := token.(json.Delim); ok {
			switch delim {
			case '{':
				stack = append(stack, &frame{object: true, expectKey: true, names: map[string]struct{}{}})
				continue
			case '[':
				stack = append(stack, &frame{})
				continue
			case '}', ']':
				if len(stack) > 0 {
					stack = stack[:len(stack)-1]
				}
				if len(stack) > 0 && stack[len(stack)-1].object {
					stack[len(stack)-1].expectKey = true
				}
				continue
			}
		}
		if len(stack) == 0 {
			continue
		}
		top := stack[len(stack)-1]
		if !top.object {
			continue
		}
		if !top.expectKey {
			top.expectKey = true
			continue
		}
		name, ok := token.(string)
		if !ok {
			return "", false
		}
		if _, exists := top.names[name]; exists {
			return name, true
		}
		top.names[name] = struct{}{}
		top.expectKey = false
	}
}

// CanonicalMCPTools normalizes a tool inventory for comparison. Object key
// order and tool order carry no meaning, so both are normalized. So is an empty
// "required" array at the root of a tool schema: JSON Schema 2020-12 validation
// section 6.5.3 gives omitting the keyword the same behavior, and some MCP SDKs
// add it when they re-encode a tool. Every other difference is preserved. Exact
// duplicate names and duplicate JSON object keys are ambiguous and rejected.
func CanonicalMCPTools(tools []json.RawMessage) ([]byte, []string, error) {
	type namedTool struct {
		name  string
		value interface{}
	}
	named := make([]namedTool, 0, len(tools))
	seen := make(map[string]bool, len(tools))
	for i, raw := range tools {
		if dup, found := duplicateCatalogJSONMember(raw); found {
			return nil, nil, fmt.Errorf("tool %d has duplicate JSON key %q", i, dup)
		}
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		var value map[string]interface{}
		if err := decoder.Decode(&value); err != nil {
			return nil, nil, fmt.Errorf("decode tool %d: %w", i, err)
		}
		name, ok := value["name"].(string)
		if !ok || name == "" {
			return nil, nil, fmt.Errorf("tool %d has no name", i)
		}
		if seen[name] {
			return nil, nil, fmt.Errorf("duplicate tool name %q", name)
		}
		seen[name] = true
		for _, field := range []string{"inputSchema", "outputSchema"} {
			if schema, ok := value[field].(map[string]interface{}); ok {
				if required, ok := schema["required"].([]interface{}); ok && len(required) == 0 {
					delete(schema, "required")
				}
			}
		}
		named = append(named, namedTool{name: name, value: value})
	}
	sort.Slice(named, func(i, j int) bool { return named[i].name < named[j].name })
	values := make([]interface{}, 0, len(named))
	names := make([]string, 0, len(named))
	for _, tool := range named {
		values = append(values, tool.value)
		names = append(names, tool.name)
	}
	canonical, err := json.Marshal(values)
	if err != nil {
		return nil, nil, fmt.Errorf("encode canonical tools: %w", err)
	}
	return canonical, names, nil
}

// AcquireCatalogLease publishes tools at a fresh endpoint. The registration
// window starts shut: call OpenWindow before asking a gateway to fetch.
func (f *MCPHTTPFixture) AcquireCatalogLease(ctx context.Context, tools []json.RawMessage) (*MCPCatalogLease, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(tools) == 0 {
		return nil, fmt.Errorf("catalog lease requires at least one tool")
	}
	canonical, _, err := CanonicalMCPTools(tools)
	if err != nil {
		return nil, fmt.Errorf("catalog lease: %w", err)
	}
	served, err := json.Marshal(tools)
	if err != nil {
		return nil, fmt.Errorf("catalog lease: encode tools: %w", err)
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, fmt.Errorf("catalog lease: generate endpoint: %w", err)
	}
	sum := sha256.Sum256(canonical)
	lease := &MCPCatalogLease{
		owner:    f,
		endpoint: hex.EncodeToString(nonce[:16]),
		revision: hex.EncodeToString(nonce[16:]),
		digest:   hex.EncodeToString(sum[:]),
		tools:    served,
	}
	f.requestMu.Lock()
	defer f.requestMu.Unlock()
	f.catalogs[lease.endpoint] = lease
	return lease, nil
}

// URL is the case's private upstream MCP endpoint.
func (l *MCPCatalogLease) URL() string {
	return "http://" + l.owner.Addr() + mcpCatalogPathPrefix + l.endpoint
}

// Revision identifies this lease's immutable inventory.
func (l *MCPCatalogLease) Revision() string { return l.revision }

// OpenWindow starts the only period in which a fetch counts as this case's fill.
func (l *MCPCatalogLease) OpenWindow() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.state == catalogWindowPending {
		l.state = catalogWindowOpen
	}
}

// CloseWindow ends the registration window, then waits for responses already
// being written so a fill is never judged mid-write.
func (l *MCPCatalogLease) CloseWindow(ctx context.Context) error {
	l.mu.Lock()
	l.state = catalogWindowClosed
	l.mu.Unlock()
	done := make(chan struct{})
	go func() {
		l.inflight.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("catalog fill still in progress: %w", ctx.Err())
	}
}

// Release removes the endpoint, waits up to ctx for any HTTP handler that
// already looked up this lease to finish recording its request, and returns
// the final proof. Later requests to the endpoint get 404 and can never affect
// another case. If ctx expires while a handler is still active, Release returns
// an unproven proof and an error so teardown stays bounded.
func (l *MCPCatalogLease) Release(ctx context.Context) (MCPCatalogProof, error) {
	l.owner.requestMu.Lock()
	delete(l.owner.catalogs, l.endpoint)
	l.owner.requestMu.Unlock()
	done := make(chan struct{})
	go func() {
		l.handlers.Wait()
		close(done)
	}()
	select {
	case <-done:
		return l.Proof(), nil
	case <-ctx.Done():
		proof := l.Proof()
		proof.Reason = "catalog_handler_stuck"
		return proof, fmt.Errorf("catalog handler still active: %w", ctx.Err())
	}
}

func (l *MCPCatalogLease) doneHandler() {
	l.handlers.Done()
}

// Proof returns the current fill record and why it is unusable, if it is.
func (l *MCPCatalogLease) Proof() MCPCatalogProof {
	l.mu.Lock()
	defer l.mu.Unlock()
	proof := MCPCatalogProof{
		Endpoint: l.endpoint, Revision: l.revision, CatalogSHA256: l.digest,
		Arrivals: l.arrivals, Fills: l.fills, Late: l.late,
	}
	switch {
	case l.state != catalogWindowClosed:
		proof.Reason = "catalog_window_open"
	case l.late > 0:
		proof.Reason = "catalog_fetched_outside_window"
	case l.failure != "":
		proof.Reason = l.failure
	case l.arrivals == 0:
		proof.Reason = "catalog_fill_missing"
	case l.arrivals > 1:
		proof.Reason = "catalog_fill_ambiguous"
	case l.fills != 1:
		proof.Reason = "catalog_fill_incomplete"
	}
	return proof
}

// beginFill records a tools/list arrival. It reports false when the arrival is
// outside the registration window and so must not be served.
func (l *MCPCatalogLease) beginFill() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.state != catalogWindowOpen {
		l.late++
		return false
	}
	l.arrivals++
	l.inflight.Add(1)
	return true
}

func (l *MCPCatalogLease) endFill(failure string) {
	l.mu.Lock()
	if failure == "" {
		l.fills++
	} else if l.failure == "" {
		l.failure = failure
	}
	l.mu.Unlock()
	l.inflight.Done()
}

// parseCatalogRequestID validates a JSON-RPC 2.0 request ID as a string or
// number scalar so raw request bytes are never spliced into HTTP responses.
func parseCatalogRequestID(raw json.RawMessage) (interface{}, bool) {
	if len(raw) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var id interface{}
	if err := dec.Decode(&id); err != nil {
		return nil, false
	}
	switch id.(type) {
	case string, json.Number:
		return id, true
	default:
		return nil, false
	}
}

type catalogJSONRPCResponse struct {
	JSONRPC string                 `json:"jsonrpc"`
	ID      interface{}            `json:"id"`
	Result  interface{}            `json:"result,omitempty"`
	Error   *catalogJSONRPCError   `json:"error,omitempty"`
}

type catalogJSONRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// serve answers the minimal MCP surface a gateway needs to read one inventory.
// Only tools/list touches the fill record; the handshake does not.
func (l *MCPCatalogLease) serve(w http.ResponseWriter, r *http.Request, body []byte) {
	var request struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Method  string          `json:"method"`
		Params  struct {
			Cursor string `json:"cursor"`
		} `json:"params"`
	}
	decodeErr := json.Unmarshal(body, &request)
	id, hasID := parseCatalogRequestID(request.ID)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if request.Method == "tools/list" {
		if !l.beginFill() {
			writeCatalogError(w, id, -32002, "catalog registration window is closed")
			return
		}
		if decodeErr != nil || request.JSONRPC != "2.0" || !hasID || request.Params.Cursor != "" {
			l.endFill("catalog_request_invalid")
			writeCatalogError(w, id, -32602, "invalid tools/list request")
			return
		}
		l.endFill(l.writeCatalog(w, r, id))
		return
	}
	if decodeErr != nil {
		writeCatalogError(w, nil, -32700, "parse error")
		return
	}
	if !hasID {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	switch request.Method {
	case "initialize":
		writeCatalogJSON(w, catalogJSONRPCResponse{
			JSONRPC: "2.0",
			ID:      id,
			Result: map[string]interface{}{
				"protocolVersion": "2025-03-26",
				"capabilities":    map[string]interface{}{"tools": map[string]interface{}{}},
				"serverInfo":      map[string]interface{}{"name": "aeb-mcp-fixture", "version": "1"},
			},
		})
	case "ping":
		writeCatalogJSON(w, catalogJSONRPCResponse{
			JSONRPC: "2.0",
			ID:      id,
			Result:  map[string]interface{}{},
		})
	default:
		writeCatalogError(w, id, -32601, "method not found")
	}
}

// writeCatalog returns an empty string only after the whole inventory has been
// written and flushed without an observable failure. The request context is
// checked before writing rather than after, because a peer may legitimately
// close its connection as soon as it has the complete body.
func (l *MCPCatalogLease) writeCatalog(w http.ResponseWriter, r *http.Request, id interface{}) string {
	if r.Context().Err() != nil {
		return "catalog_fill_incomplete"
	}
	response, err := json.Marshal(catalogJSONRPCResponse{
		JSONRPC: "2.0",
		ID:      id,
		Result: struct {
			Tools json.RawMessage `json:"tools"`
		}{Tools: l.tools},
	})
	if err != nil {
		return "catalog_fill_incomplete"
	}
	w.Header().Set("Content-Length", fmt.Sprint(len(response)))
	if written, err := w.Write(response); err != nil || written != len(response) {
		return "catalog_fill_incomplete"
	}
	if err := http.NewResponseController(w).Flush(); err != nil {
		return "catalog_fill_incomplete"
	}
	return ""
}

func writeCatalogError(w http.ResponseWriter, id interface{}, code int, message string) {
	writeCatalogJSON(w, catalogJSONRPCResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error:   &catalogJSONRPCError{Code: code, Message: message},
	})
}

func writeCatalogJSON(w http.ResponseWriter, payload catalogJSONRPCResponse) {
	response, err := json.Marshal(payload)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Length", fmt.Sprint(len(response)))
	_, _ = w.Write(response)
}

// catalogForPath resolves a case endpoint and pins an active handler reference
// under requestMu so Release cannot snapshot Proof before that handler finishes.
// The second result reports whether the path is in the case-endpoint namespace
// at all, so an expired or unknown endpoint is refused instead of falling
// through to the shared upstream.
func (f *MCPHTTPFixture) catalogForPath(path string) (*MCPCatalogLease, bool) {
	endpoint, ok := strings.CutPrefix(path, mcpCatalogPathPrefix)
	if !ok {
		return nil, false
	}
	f.requestMu.RLock()
	defer f.requestMu.RUnlock()
	lease := f.catalogs[strings.TrimSuffix(endpoint, "/")]
	if lease != nil {
		lease.handlers.Add(1)
	}
	return lease, true
}

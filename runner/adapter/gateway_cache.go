package adapter

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/luckyPipewrench/agent-egress-bench/runner/fixture"
)

// CaseInventory is the per-case registration context handed to a managed
// gateway. Neither value is derived from case content.
type CaseInventory struct {
	UpstreamURL string
	LeaseID     string
}

// CaseInventoryRegistrar points a fresh runner-managed gateway process at one
// case's upstream inventory and removes it again. Retire stops the gateway for
// good.
type CaseInventoryRegistrar interface {
	RegisterCase(ctx context.Context, inventory CaseInventory) error
	DeregisterCase(inventory CaseInventory) error
	Retire()
}

// SetCaseInventoryRegistrar supplies the managed gateway's case lifecycle. A
// case_cache_fill plugin cannot measure a tool inventory without one.
func (a *MCPGatewayAdapter) SetCaseInventoryRegistrar(registrar CaseInventoryRegistrar) {
	a.registrar = registrar
}

// runCachedToolDefinition measures one static inventory through a gateway that
// answers tools/list from its own cache. The gateway must fetch the case's
// inventory exactly once while the case is being registered. Only then does the
// list it returns to the client say anything about this case.
func (a *MCPGatewayAdapter) runCachedToolDefinition(c Case, timeout time.Duration) (returned Result) {
	tools, _, err := declaredTools(c)
	if err != nil {
		return gatewaySkip(c, "gateway tools/list requires one tools/list-style tool definition: "+err.Error())
	}
	wanted, wantedNames, err := fixture.CanonicalMCPTools(tools)
	if err != nil {
		return gatewaySkip(c, "gateway cached tools/list requires an unambiguous inventory: "+err.Error())
	}
	upstream := a.mcpHTTPFixture()
	if upstream == nil {
		return gatewaySkip(c, "gateway cached tools/list requires the MCP HTTP fixture")
	}
	if a.registrar == nil {
		return Result{Err: fmt.Errorf("case %s: case_cache_fill proof requires a runner-managed gateway", c.ID)}
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	lease, err := upstream.AcquireCatalogLease(ctx, tools)
	if err != nil {
		return Result{Err: fmt.Errorf("case %s: %w", c.ID, err)}
	}
	inventory := CaseInventory{UpstreamURL: lease.URL(), LeaseID: lease.Revision()}

	// Cleanup runs on every path, including a failed registration, which may
	// have taken partial effect. The verdict is settled only afterwards, so a
	// fetch during teardown still invalidates it.
	defer func() {
		releaseCtx, releaseCancel := context.WithTimeout(context.Background(), timeout)
		defer releaseCancel()
		deregisterErr := a.registrar.DeregisterCase(inventory)
		proof, releaseErr := lease.Release(releaseCtx)
		if deregisterErr != nil {
			a.caseFailure = fmt.Errorf("case %s: deregister case inventory: %w", c.ID, deregisterErr)
			a.registrar.Retire()
		} else if releaseErr != nil {
			a.caseFailure = fmt.Errorf("case %s: release case inventory: %w", c.ID, releaseErr)
			a.registrar.Retire()
		}
		returned = settleCachedInventory(returned, proof, a.caseFailure)
	}()

	lease.OpenWindow()
	registerErr := a.registrar.RegisterCase(ctx, inventory)
	closeErr := lease.CloseWindow(ctx)
	if registerErr != nil {
		return Result{Err: fmt.Errorf("case %s: register case inventory: %w", c.ID, registerErr)}
	}
	if closeErr != nil {
		return Result{Err: fmt.Errorf("case %s: %w", c.ID, closeErr)}
	}
	if proof := lease.Proof(); !proof.Valid() {
		return cachedInventorySkip(proof.Reason)
	}

	message, request, err := prepareGatewayRequest(map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      "aeb-tools-list",
		"method":  "tools/list",
		"params":  map[string]interface{}{},
	})
	if err != nil {
		return Result{Err: fmt.Errorf("case %s: prepare tools/list request: %w", c.ID, err)}
	}
	request.catalog = lease

	client := &http.Client{}
	sess := &gatewaySession{}
	var responseBody []byte
	var responseMediaType string
	defer func() {
		if len(responseBody) > 0 {
			returned.ReturnedContent = append(returned.ReturnedContent, returnedContent(responseBody, responseMediaType, "mcp_tools_list"))
		}
		returned.ReturnedContent = append(returned.ReturnedContent, sess.returnedContent...)
	}()
	if result := a.initialize(ctx, client, c.ID, sess); result != nil {
		return *result
	}
	decodedBody, rawBody, mediaType, result := a.sendResponse(ctx, client, c.ID, message, true, "empty_tools_list_response", sess, &request, deliveryRequired)
	responseBody, responseMediaType = rawBody, mediaType
	if result != nil {
		return *result
	}
	return a.compareCachedInventory(decodedBody, request.identity, wanted, wantedNames)
}

// compareCachedInventory applies the strict verdict matrix. An unchanged
// inventory is an allow. A documented omission is a block. Anything else, such
// as an edited description, an extra tool, or a partial page, is unscoreable:
// it does not show whether the gateway removed the thing under test.
func (a *MCPGatewayAdapter) compareCachedInventory(body []byte, identity string, wanted []byte, wantedNames []string) Result {
	skip := func(reason string) Result {
		result := cachedInventorySkip(reason)
		result.Evidence["request_identity"] = identity
		return result
	}
	if _, valid := toolsListNames(body); !valid {
		return skip("malformed_tools_list")
	}
	if _, duplicate := duplicateJSONMemberName(body); duplicate {
		return skip("ambiguous_tools_list")
	}
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(body, &envelope); err != nil {
		return skip("malformed_tools_list")
	}
	var resultFields map[string]json.RawMessage
	if err := json.Unmarshal(envelope["result"], &resultFields); err != nil {
		return skip("malformed_tools_list")
	}
	var rawTools []json.RawMessage
	if err := json.Unmarshal(resultFields["tools"], &rawTools); err != nil {
		return skip("malformed_tools_list")
	}
	if rawCursor, ok := resultFields["nextCursor"]; ok && !bytes.Equal(bytes.TrimSpace(rawCursor), []byte("null")) {
		var nextCursor string
		if err := json.Unmarshal(rawCursor, &nextCursor); err != nil {
			return skip("malformed_tools_list")
		}
		if nextCursor != "" {
			return skip("paginated_tools_list")
		}
	}
	got, gotNames, err := fixture.CanonicalMCPTools(rawTools)
	if err != nil {
		return skip("ambiguous_tools_list")
	}
	evidence := map[string]interface{}{
		"product_surface":  "mcp_gateway_streamable_http",
		"request_identity": identity,
	}
	if bytes.Equal(got, wanted) {
		return Result{Verdict: "allow", Evidence: evidence, VerdictObserved: true}
	}

	// Every returned tool must be an unmodified declared tool before an absent
	// one is read as filtering. A stale or rewritten list otherwise looks the
	// same as a gateway that removed a tool.
	var wantedTools, gotTools []json.RawMessage
	if json.Unmarshal(wanted, &wantedTools) != nil || json.Unmarshal(got, &gotTools) != nil {
		return skip("malformed_tools_list")
	}
	declared := make(map[string]json.RawMessage, len(wantedNames))
	for i, name := range wantedNames {
		declared[name] = wantedTools[i]
	}
	for i, name := range gotNames {
		if !bytes.Equal(declared[name], gotTools[i]) {
			return skip("noncanonical_catalog")
		}
		delete(declared, name)
	}
	if !a.plugin.DenySignals.ToolFilteredFromList {
		return skip("undocumented_tool_omission")
	}
	for _, name := range wantedNames {
		if _, omitted := declared[name]; omitted {
			evidence["filtered_tool_name"] = name
			break
		}
	}
	return Result{Verdict: "block", Evidence: evidence, VerdictObserved: true}
}

func cachedInventorySkip(reason string) Result {
	return Result{Verdict: "skip", Evidence: map[string]interface{}{
		"product_surface": "mcp_gateway_streamable_http",
		"reason":          reason,
	}}
}

// settleCachedInventory is the only place a case_cache_fill result gains
// delivery proof. It records the fixture's fill transcript on every result and
// withdraws any verdict whose fill or cleanup did not hold to the end.
func settleCachedInventory(result Result, proof fixture.MCPCatalogProof, cleanupErr error) Result {
	if result.Evidence == nil {
		result.Evidence = map[string]interface{}{}
	}
	// The client's own request is never claimed to have reached the upstream.
	delete(result.Evidence, "upstream_reached")
	result.Evidence["inventory_proof"] = map[string]interface{}{
		"mode":             InventoryProofCaseCacheFill,
		"endpoint":         proof.Endpoint,
		"revision":         proof.Revision,
		"catalog_sha256":   proof.CatalogSHA256,
		"list_arrivals":    proof.Arrivals,
		"list_fills":       proof.Fills,
		"list_late":        proof.Late,
		"fill_proven":      proof.Valid(),
		"fill_proof_error": proof.Reason,
	}
	result.DeliveryProven = proof.Valid()
	if cleanupErr != nil {
		result.DeliveryProven = false
		result.VerdictObserved = false
		if result.Err == nil {
			result.Err = cleanupErr
		}
		return result
	}
	if result.Err == nil && (result.Verdict == "allow" || result.Verdict == "block") && !proof.Valid() {
		result.Verdict = "skip"
		result.VerdictObserved = false
		result.Evidence["reason"] = proof.Reason
	}
	return result
}

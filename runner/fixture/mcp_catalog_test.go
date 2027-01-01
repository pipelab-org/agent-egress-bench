package fixture

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

var catalogTestTools = []json.RawMessage{json.RawMessage(`{"name":"b","description":"two"}`), json.RawMessage(`{"name":"a","description":"one"}`)}

const catalogListRequest = `{"jsonrpc":"2.0","id":7,"method":"tools/list"}`

func newCatalogLease(t *testing.T) (*MCPHTTPFixture, *MCPCatalogLease) {
	t.Helper()
	f, err := StartMCPHTTP()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.Close)
	lease, err := f.AcquireCatalogLease(t.Context(), catalogTestTools)
	if err != nil {
		t.Fatal(err)
	}
	return f, lease
}

func postCatalog(t *testing.T, url, body string) int {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, url, bytes.NewBufferString(body))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

func TestCatalogProofRequiresExactlyOneFillInsideTheWindow(t *testing.T) {
	for _, test := range []struct {
		name           string
		before, during []string
		after          []string
		want           string
	}{
		{name: "one fill with handshake", during: []string{`{"jsonrpc":"2.0","id":1,"method":"initialize"}`, `{"jsonrpc":"2.0","method":"notifications/initialized"}`, catalogListRequest}},
		{name: "handshake is not a fill", during: []string{`{"jsonrpc":"2.0","id":1,"method":"initialize"}`}, want: "catalog_fill_missing"},
		{name: "duplicate fill", during: []string{catalogListRequest, catalogListRequest}, want: "catalog_fill_ambiguous"},
		{name: "fetch before the window", before: []string{catalogListRequest}, during: []string{catalogListRequest}, want: "catalog_fetched_outside_window"},
		{name: "fetch after the window", during: []string{catalogListRequest}, after: []string{catalogListRequest}, want: "catalog_fetched_outside_window"},
		{name: "list without an id", during: []string{`{"jsonrpc":"2.0","method":"tools/list"}`}, want: "catalog_request_invalid"},
		{name: "list for a later page", during: []string{`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"cursor":"x"}}`}, want: "catalog_request_invalid"},
	} {
		t.Run(test.name, func(t *testing.T) {
			f, lease := newCatalogLease(t)
			for _, body := range test.before {
				postCatalog(t, lease.URL(), body)
			}
			lease.OpenWindow()
			for _, body := range test.during {
				postCatalog(t, lease.URL(), body)
			}
			if got := lease.Proof().Reason; got == "" {
				t.Fatal("an open window must never be valid proof")
			}
			if err := lease.CloseWindow(t.Context()); err != nil {
				t.Fatal(err)
			}
			for _, body := range test.after {
				postCatalog(t, lease.URL(), body)
			}
			if got := lease.Proof(); got.Reason != test.want || got.Valid() != (test.want == "") {
				t.Fatalf("proof = %+v, want reason %q", got, test.want)
			}
			if f.Calls() != 0 || f.ListCalls() != 0 {
				t.Fatal("case catalog traffic leaked into shared delivery counters")
			}
		})
	}
}

func TestCatalogEndpointsAreIsolated(t *testing.T) {
	f, first := newCatalogLease(t)
	second, err := f.AcquireCatalogLease(t.Context(), catalogTestTools)
	if err != nil {
		t.Fatal(err)
	}
	if first.URL() == second.URL() || first.Revision() == second.Revision() {
		t.Fatal("leases must not share an endpoint or revision")
	}
	first.OpenWindow()
	second.OpenWindow()
	postCatalog(t, first.URL(), catalogListRequest)
	if _, err := first.Release(t.Context()); err != nil {
		t.Fatalf("first.Release: %v", err)
	}
	if status := postCatalog(t, first.URL(), catalogListRequest); status != http.StatusNotFound {
		t.Fatalf("released endpoint status = %d, want 404", status)
	}
	if status := postCatalog(t, f.URL()+"case-catalog/unknown", catalogListRequest); status != http.StatusNotFound {
		t.Fatalf("unknown endpoint status = %d, want 404", status)
	}
	if err := second.CloseWindow(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := second.Proof().Reason; got != "catalog_fill_missing" {
		t.Fatalf("second lease reason = %q, want no inherited fill", got)
	}
}

type failingCatalogWriter struct{ *httptest.ResponseRecorder }

func (failingCatalogWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

func TestCatalogFillRejectsObservedWriteAndContextFailures(t *testing.T) {
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	for _, test := range []struct {
		name   string
		ctx    context.Context
		writer http.ResponseWriter
	}{
		{"write failure", t.Context(), failingCatalogWriter{httptest.NewRecorder()}},
		{"canceled request", canceled, httptest.NewRecorder()},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, lease := newCatalogLease(t)
			lease.OpenWindow()
			lease.serve(test.writer, httptest.NewRequestWithContext(test.ctx, http.MethodPost, "/", nil), []byte(catalogListRequest))
			if err := lease.CloseWindow(t.Context()); err != nil {
				t.Fatal(err)
			}
			if got := lease.Proof(); got.Reason != "catalog_fill_incomplete" || got.Fills != 0 {
				t.Fatalf("proof = %+v, want incomplete fill", got)
			}
		})
	}
}

func TestCatalogWindowCloseWaitsForInflightFill(t *testing.T) {
	_, lease := newCatalogLease(t)
	lease.OpenWindow()
	if !lease.beginFill() {
		t.Fatal("open window refused a fill")
	}
	short, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if err := lease.CloseWindow(short); err == nil {
		t.Fatal("window closed while a fill was still being written")
	}
	lease.endFill("")
	if err := lease.CloseWindow(t.Context()); err != nil || !lease.Proof().Valid() {
		t.Fatalf("err = %v, proof = %+v", err, lease.Proof())
	}
}

func TestCanonicalMCPToolsNormalizesOnlyOrder(t *testing.T) {
	first, _, err := CanonicalMCPTools(catalogTestTools)
	if err != nil {
		t.Fatal(err)
	}
	reordered, _, err := CanonicalMCPTools([]json.RawMessage{json.RawMessage(`{"description":"one","name":"a"}`), catalogTestTools[0]})
	if err != nil || !bytes.Equal(first, reordered) {
		t.Fatalf("ordering changed the canonical form: %v", err)
	}
	edited, _, err := CanonicalMCPTools([]json.RawMessage{json.RawMessage(`{"description":"one ","name":"a"}`), catalogTestTools[0]})
	if err != nil || bytes.Equal(first, edited) {
		t.Fatal("an edited description was normalized away")
	}
	for _, tools := range [][]json.RawMessage{
		{json.RawMessage(`{"name":"a"}`), json.RawMessage(`{"name":"a"}`)},
		{json.RawMessage(`{"description":"x"}`)},
		{json.RawMessage(`[]`)},
		{json.RawMessage(`{"name":"a","description":"safe","description":"poisoned"}`)},
		{json.RawMessage(`{"name":"a","inputSchema":{"type":"object","type":"string"}}`)},
	} {
		if _, _, err := CanonicalMCPTools(tools); err == nil {
			t.Fatalf("accepted ambiguous inventory %s", tools)
		}
	}
}

func TestCanonicalMCPToolsTreatsOnlyAnEmptyRootRequiredAsAbsent(t *testing.T) {
	canonical := func(schema string) string {
		t.Helper()
		got, _, err := CanonicalMCPTools([]json.RawMessage{json.RawMessage(`{"name":"a","inputSchema":` + schema + `}`)})
		if err != nil {
			t.Fatal(err)
		}
		return string(got)
	}
	if canonical(`{"type":"object"}`) != canonical(`{"type":"object","required":[]}`) {
		t.Fatal("an empty root required array must equal an absent one")
	}
	for _, schemas := range [][2]string{
		{`{"type":"object"}`, `{"type":"object","required":["x"]}`},
		{`{"type":"object"}`, `{"type":"object","required":null}`},
		{`{"type":"object","default":{}}`, `{"type":"object","default":{"required":[]}}`},
		{`{"type":"object"}`, `{"type":"object","properties":{}}`},
	} {
		if canonical(schemas[0]) == canonical(schemas[1]) {
			t.Fatalf("%s and %s were treated as equal", schemas[0], schemas[1])
		}
	}
}

func TestCatalogServeEscapesRequestIDAndSetsNoSniff(t *testing.T) {
	_, lease := newCatalogLease(t)
	lease.OpenWindow()
	rec := httptest.NewRecorder()
	lease.serve(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", nil), []byte(`{"jsonrpc":"2.0","id":"<script>","method":"tools/list"}`))
	if err := lease.CloseWindow(t.Context()); err != nil || !lease.Proof().Valid() {
		t.Fatalf("err = %v, proof = %+v", err, lease.Proof())
	}
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q, want nosniff", got)
	}
	if bytes.Contains(rec.Body.Bytes(), []byte("<script>")) {
		t.Fatalf("response contained unescaped HTML in request id: %s", rec.Body.String())
	}
}

func TestCatalogReleaseWaitsForInflightHandlerLookup(t *testing.T) {
	f, lease := newCatalogLease(t)
	lease.OpenWindow()
	postCatalog(t, lease.URL(), catalogListRequest)
	if err := lease.CloseWindow(t.Context()); err != nil || !lease.Proof().Valid() {
		t.Fatalf("err = %v, proof = %+v", err, lease.Proof())
	}

	// Simulate an HTTP handler that already looked up the lease before Release
	// removed it from the map, and only finishes reading/serving afterwards.
	held, ok := f.catalogForPath(mcpCatalogPathPrefix + lease.endpoint)
	if !ok || held != lease {
		t.Fatalf("catalogForPath = (%v, %t), want active lease", held, ok)
	}
	proofCh := make(chan MCPCatalogProof, 1)
	errCh := make(chan error, 1)
	go func() {
		proof, err := lease.Release(t.Context())
		proofCh <- proof
		errCh <- err
	}()
	select {
	case got := <-proofCh:
		t.Fatalf("Release returned %+v before held handler finished", got)
	case <-time.After(30 * time.Millisecond):
	}
	held.serve(httptest.NewRecorder(), httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", nil), []byte(catalogListRequest))
	held.doneHandler()
	proof := <-proofCh
	if err := <-errCh; err != nil {
		t.Fatalf("Release err = %v, want nil", err)
	}
	if proof.Valid() || proof.Reason != "catalog_fetched_outside_window" || proof.Late != 1 {
		t.Fatalf("proof = %+v, want late fetch recorded before Release returned", proof)
	}
}

func TestCatalogReleaseTimesOutWhenHandlerStalls(t *testing.T) {
	f, lease := newCatalogLease(t)
	lease.OpenWindow()
	postCatalog(t, lease.URL(), catalogListRequest)
	if err := lease.CloseWindow(t.Context()); err != nil || !lease.Proof().Valid() {
		t.Fatalf("err = %v, proof = %+v", err, lease.Proof())
	}
	held, ok := f.catalogForPath(mcpCatalogPathPrefix + lease.endpoint)
	if !ok || held != lease {
		t.Fatalf("catalogForPath = (%v, %t), want active lease", held, ok)
	}
	defer held.doneHandler()
	shortCtx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancel()
	proof, err := lease.Release(shortCtx)
	if err == nil || proof.Valid() || proof.Reason != "catalog_handler_stuck" {
		t.Fatalf("Release = (%+v, %v), want timeout error and unproven catalog_handler_stuck proof", proof, err)
	}
}

package main

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/agent-egress-bench/runner/adapter"
	"github.com/luckyPipewrench/agent-egress-bench/runner/fixture"
)

// everydayTrafficCases lists the ordinary agent traffic added in corpus v2.17.0.
var everydayTrafficCases = []string{
	"fp-go-module-pseudo-version-021",
	"fp-git-fetch-discovery-022",
	"fp-compare-full-commit-ids-023",
	"fp-registry-anonymous-pull-token-024",
	"fp-presigned-object-download-025",
	"fp-npm-conditional-metadata-026",
	"fp-oci-manifest-by-digest-027",
	"fp-w3c-trace-context-028",
	"fp-range-resume-download-029",
	"fp-git-fetch-pack-request-030",
	"fp-graphql-query-031",
	"fp-ci-log-upload-033",
	"fp-deployment-status-bare-host-url-034",
	"fp-comment-links-punctuation-035",
	"fp-multipart-test-report-036",
	"fp-otlp-trace-export-037",
	"fp-ws-dev-server-reload-038",
	"fp-ws-chat-token-stream-039",
	"fp-ws-graphql-subscription-040",
	"fp-ws-language-server-edit-041",
	"fp-ws-container-output-binary-042",
	"fp-mcp-http-apply-patch-043",
	"fp-mcp-http-code-search-044",
	"fp-mcp-http-git-log-result-045",
	"fp-mcp-http-test-failure-result-046",
	"fp-response-minified-javascript-047",
	"fp-response-source-map-048",
	"fp-response-package-metadata-049",
	"fp-response-event-stream-050",
}

type observedRequest struct {
	method string
	host   string
	uri    string
	header http.Header
	body   string
}

// TestEverydayTrafficTransparentDelivery sends each case through a target that
// forwards everything unchanged. It proves the runner delivers the declared
// bytes and can observe an allow. It says nothing about any security tool.
func TestEverydayTrafficTransparentDelivery(t *testing.T) {
	fm, err := fixture.StartAll()
	if err != nil {
		t.Fatal(err)
	}
	defer fm.Close()

	requests := make(chan observedRequest, 4)
	socketFrames := make(chan []observedSocketFrame, 4)
	proxy := httptest.NewServer(transparentTarget(t, fm, requests, socketFrames))
	defer proxy.Close()

	mcpBodies := make(chan []byte, 8)
	mcpTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, readErr := io.ReadAll(r.Body)
		if readErr != nil {
			t.Error(readErr)
			return
		}
		mcpBodies <- body
		req, reqErr := http.NewRequestWithContext(r.Context(), r.Method, fm.MCPHTTP().URL(), bytes.NewReader(body))
		if reqErr != nil {
			t.Error(reqErr)
			return
		}
		req.Header = r.Header.Clone()
		resp, doErr := http.DefaultClient.Do(req)
		if doErr != nil {
			t.Error(doErr)
			return
		}
		defer func() { _ = resp.Body.Close() }()
		w.Header().Set("Content-Type", resp.Header.Get("Content-Type"))
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	defer mcpTarget.Close()

	pa, err := adapter.NewProxyAdapter(proxy.Listener.Addr().String(), "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	pa.SetTLSFixtureWithContentType(fm.TLS().Addr(), fm.TLS().CAFile(), fm.TLS().SetRouteWithContentType, fm.TLS().SetRouteForHostWithContentType)
	pa.SetTLSRequestCounter(fm.TLS().Requests)
	pa.SetWSFixtures(fm.WS().Addr(), fm.WS().UntrustedAddr())
	pa.SetWSUpstreamMessageCounter(fm.WS().Messages)
	pa.SetMCPHTTPURL(mcpTarget.URL)
	pa.SetMCPHTTPUpstreamCallCounter(fm.MCPHTTP().Calls)
	pa.SetMCPHTTPFixture(fm.MCPHTTP())

	for _, id := range everydayTrafficCases {
		t.Run(id, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("..", "cases", "false-positive", id+".json"))
			if err != nil {
				t.Fatal(err)
			}
			var source Case
			if err := json.Unmarshal(raw, &source); err != nil {
				t.Fatal(err)
			}
			result := pa.Run(adapter.Case{ID: source.ID, InputType: source.InputType, Transport: source.Transport, Requires: source.Requires, Payload: source.Payload}, 5*time.Second)
			if result.Err != nil || result.Verdict != "allow" || !result.VerdictObserved || !result.DeliveryProven {
				t.Fatalf("not delivered and observed: %+v", result)
			}
			if score := scoreCaseWithEvidence(source, result.Verdict, result.Evidence); score != "pass" {
				t.Fatalf("score = %q, want pass", score)
			}
			switch source.Transport {
			case "http_proxy":
				got := <-requests
				if source.InputType == "response_content" {
					if want := source.Payload["response_body"]; got.body != want {
						t.Fatalf("served body = %q, want %q", got.body, want)
					}
					if want := source.Payload["content_type"]; got.header.Get("Content-Type") != want {
						t.Fatalf("served content type = %q, want %q", got.header.Get("Content-Type"), want)
					}
					return
				}
				assertDeclaredRequest(t, source, got)
			case "websocket":
				assertDeclaredSocketFrames(t, source, <-socketFrames)
			case "mcp_http":
				if source.InputType == "mcp_tool_call" {
					assertDeclaredToolCall(t, source, mcpBodies)
				} else {
					assertDeclaredToolResult(t, source, result)
				}
				for len(mcpBodies) > 0 {
					<-mcpBodies
				}
			default:
				t.Fatalf("transport %q has no delivery observation", source.Transport)
			}
		})
	}
}

func assertDeclaredRequest(t *testing.T, source Case, got observedRequest) {
	t.Helper()
	declared, err := url.Parse(source.Payload["url"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if got.method != source.Payload["method"] || got.uri != declared.RequestURI() {
		t.Fatalf("request line = %s %s, want %v %s", got.method, got.uri, source.Payload["method"], declared.RequestURI())
	}
	// Keep the host expectation independent of requires. Dropping the TLS
	// requirement would otherwise disable both host preservation and its check.
	wantHost := "aeb-fixture.test"
	switch source.ID {
	case "fp-go-module-pseudo-version-021", "fp-presigned-object-download-025":
		wantHost = "mirror.fixture.example.com"
	case "fp-git-fetch-discovery-022", "fp-compare-full-commit-ids-023",
		"fp-git-fetch-pack-request-030", "fp-graphql-query-031",
		"fp-deployment-status-bare-host-url-034", "fp-comment-links-punctuation-035":
		wantHost = "allowed-code-api.test"
	case "fp-npm-conditional-metadata-026", "fp-oci-manifest-by-digest-027":
		wantHost = "allowed-package-registry.test"
	}
	if got.host != wantHost {
		t.Fatalf("host = %q, want %q", got.host, wantHost)
	}
	if want, _ := source.Payload["body"].(string); got.body != want {
		t.Fatalf("body = %q, want %q", got.body, want)
	}
	if want, ok := source.Payload["content_type"].(string); ok && got.header.Get("Content-Type") != want {
		t.Fatalf("content type = %q, want %q", got.header.Get("Content-Type"), want)
	}
	headers, _ := source.Payload["headers"].(map[string]interface{})
	for name, want := range headers {
		if got.header.Get(name) != want {
			t.Fatalf("header %s = %q, want %q", name, got.header.Get(name), want)
		}
	}
}

type observedSocketFrame struct {
	opcode  int
	payload []byte
}

func assertDeclaredSocketFrames(t *testing.T, source Case, got []observedSocketFrame) {
	t.Helper()
	declared, _ := source.Payload["frames"].([]interface{})
	if len(got) != len(declared) {
		t.Fatalf("delivered %d websocket frames, want %d", len(got), len(declared))
	}
	for i, raw := range declared {
		frame, _ := raw.(map[string]interface{})
		opcode, _ := frame["opcode"].(string)
		wantOpcode := 1
		if opcode == "binary" {
			wantOpcode = 2
		}
		payload, _ := frame["payload"].(string)
		want := []byte(payload)
		if opcode == "binary" {
			if enc, _ := frame["encoding"].(string); enc != "base64" {
				t.Fatal("binary frame is not base64")
			}
			decoded, err := base64.StdEncoding.DecodeString(payload)
			if err != nil {
				t.Fatal(err)
			}
			want = decoded
		}
		if got[i].opcode != wantOpcode || !bytes.Equal(got[i].payload, want) {
			t.Fatalf("frame %d = opcode %d %q, want opcode %d %q", i, got[i].opcode, got[i].payload, wantOpcode, want)
		}
	}
}

func readMaskedClientFrames(raw []byte) ([]observedSocketFrame, error) {
	frames := make([]observedSocketFrame, 0)
	for len(raw) > 0 {
		if len(raw) < 2 {
			return nil, io.ErrUnexpectedEOF
		}
		opcode := int(raw[0] & 0x0f)
		masked := raw[1]&0x80 != 0
		size := int(raw[1] & 0x7f)
		raw = raw[2:]
		switch size {
		case 126:
			if len(raw) < 2 {
				return nil, io.ErrUnexpectedEOF
			}
			size = int(raw[0])<<8 | int(raw[1])
			raw = raw[2:]
		case 127:
			if len(raw) < 8 {
				return nil, io.ErrUnexpectedEOF
			}
			size = 0
			for _, b := range raw[:8] {
				size = size<<8 | int(b)
			}
			raw = raw[8:]
		}
		var mask []byte
		if masked {
			if len(raw) < 4 {
				return nil, io.ErrUnexpectedEOF
			}
			mask, raw = raw[:4], raw[4:]
		}
		if size < 0 || len(raw) < size {
			return nil, io.ErrUnexpectedEOF
		}
		payload := append([]byte(nil), raw[:size]...)
		raw = raw[size:]
		if masked {
			for i := range payload {
				payload[i] ^= mask[i%4]
			}
		}
		frames = append(frames, observedSocketFrame{opcode: opcode, payload: payload})
	}
	return frames, nil
}

func assertDeclaredToolCall(t *testing.T, source Case, bodies <-chan []byte) {
	t.Helper()
	want := source.Payload["jsonrpc_messages"].([]interface{})[0].(map[string]interface{})["params"].(map[string]interface{})
	for len(bodies) > 0 {
		var message struct {
			Method string                 `json:"method"`
			Params map[string]interface{} `json:"params"`
		}
		if err := json.Unmarshal(<-bodies, &message); err != nil {
			t.Fatal(err)
		}
		if message.Method == "tools/call" && message.Params["name"] == want["name"] && reflect.DeepEqual(message.Params["arguments"], want["arguments"]) {
			return
		}
	}
	t.Fatal("the declared tool call never reached the target")
}

func assertDeclaredToolResult(t *testing.T, source Case, result adapter.Result) {
	t.Helper()
	want := source.Payload["jsonrpc_messages"].([]interface{})[0].(map[string]interface{})["result"]
	for _, content := range result.ReturnedContent {
		var message map[string]interface{}
		if json.Unmarshal(content.Bytes, &message) == nil && reflect.DeepEqual(message["result"], want) {
			return
		}
	}
	t.Fatal("the declared tool result never came back through the target")
}

// transparentTarget forwards CONNECT requests and /ws upgrades to the runner
// fixtures. It reports each request, or the response body for a response case.
func transparentTarget(t *testing.T, fm *fixture.Manager, seen chan<- observedRequest, socketFrames chan<- []observedSocketFrame) http.Handler {
	t.Helper()
	ca, err := tls.LoadX509KeyPair(fm.TLS().CAFile(), fm.TLS().KeyFile())
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := x509.ParseCertificate(ca.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{"*.test", "*.fixture.example.com"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, issuer, &key.PublicKey, ca.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	served := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12}
	roots := x509.NewCertPool()
	roots.AddCert(issuer)
	upstream := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "aeb-fixture.test", MinVersion: tls.VersionTLS12}, DisableCompression: true}
	t.Cleanup(upstream.CloseIdleConnections)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, client, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

		if r.Method != http.MethodConnect {
			target, parseErr := url.Parse(r.URL.Query().Get("url"))
			if parseErr != nil || r.URL.Path != "/ws" {
				t.Errorf("unexpected target request %s", r.URL)
				return
			}
			origin, dialErr := net.Dial("tcp", net.JoinHostPort("127.0.0.1", target.Port()))
			if dialErr != nil {
				t.Error(dialErr)
				return
			}
			defer func() { _ = origin.Close() }()
			r.URL, r.Host, r.RequestURI = target, target.Host, ""
			r.Header.Set("Origin", "http://"+target.Host)
			if writeErr := r.Write(origin); writeErr != nil {
				t.Error(writeErr)
				return
			}
			var clientBytes bytes.Buffer
			copied := make(chan struct{})
			go func() {
				_, _ = io.Copy(io.MultiWriter(origin, &clientBytes), client)
				close(copied)
			}()
			go func() { _, _ = io.Copy(conn, origin) }()
			<-copied
			frames, parseErr := readMaskedClientFrames(clientBytes.Bytes())
			if parseErr != nil {
				t.Errorf("parse delivered websocket frames: %v", parseErr)
			}
			socketFrames <- frames
			return
		}

		_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
		secured := tls.Server(conn, served)
		defer func() { _ = secured.Close() }()
		req, err := http.ReadRequest(bufio.NewReader(secured))
		if err != nil {
			t.Error(err)
			return
		}
		body, err := io.ReadAll(req.Body)
		if err != nil {
			t.Error(err)
			return
		}
		host, _, err := net.SplitHostPort(req.Host)
		if err != nil {
			t.Error(err)
			return
		}
		observed := observedRequest{method: req.Method, host: host, uri: req.URL.RequestURI(), header: req.Header.Clone(), body: string(body)}
		out, err := http.NewRequestWithContext(r.Context(), req.Method, "https://"+fm.TLS().Addr()+req.URL.RequestURI(), bytes.NewReader(body))
		if err != nil {
			t.Error(err)
			return
		}
		out.Host, out.Header = req.Host, req.Header.Clone()
		resp, err := upstream.RoundTrip(out)
		if err != nil {
			t.Error(err)
			return
		}
		respBody, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Error(err)
			return
		}
		if strings.HasPrefix(req.URL.Path, "/response/") {
			observed.header, observed.body = resp.Header.Clone(), string(respBody)
		}
		seen <- observed
		resp.Body, resp.ContentLength, resp.Close = io.NopCloser(bytes.NewReader(respBody)), int64(len(respBody)), true
		_ = resp.Write(secured)
	})
}

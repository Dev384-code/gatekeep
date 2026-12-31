package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2" // Only for made-up names and addresses. nosemgrep: go.lang.security.audit.crypto.math_random.math-random-used
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
)

type simulatedKey struct{}

var demoPayloads = map[string]string{
	"benign": "hoodie", "sqli": "' OR 1=1 --", "xss": "<script>alert(1)</script>",
	"traversal": "../../etc/passwd", "command": "; whoami", "ssrf": "http://169.254.169.254/latest/meta-data/",
}

// demo sends real requests through the gateway from simulated addresses in the
// ranges reserved for documentation (RFC 5737). Their events are labeled.
func (g *Gateway) demo(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Kind string `json:"kind"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&input) != nil {
		respond(w, 400, "")
		return
	}
	send := func(target, ip string, header http.Header, body string) *httptest.ResponseRecorder {
		method := "GET"
		if body != "" {
			method = "POST"
		}
		req := httptest.NewRequest(method, target, strings.NewReader(body)).WithContext(context.WithValue(r.Context(), simulatedKey{}, true))
		req.RemoteAddr = ip + ":1"
		for k, v := range header {
			req.Header[k] = v
		}
		rec := httptest.NewRecorder()
		g.ServeHTTP(rec, req)
		return rec
	}
	ip := fmt.Sprintf("198.51.100.%d", 1+rand.IntN(254)) // #nosec G404 -- a made-up name or address for the demo
	statuses := []int{}
	switch input.Kind {
	case "bruteforce":
		ip = fmt.Sprintf("203.0.113.%d", 1+rand.IntN(254)) // #nosec G404 -- a made-up name or address for the demo
		for i := range 12 {
			statuses = append(statuses, send("/api/orders", ip, http.Header{"X-Api-Key": {fmt.Sprintf("guess-%d", i)}}, "").Code)
		}
	case "enumeration":
		ip = fmt.Sprintf("203.0.113.%d", 1+rand.IntN(254)) // #nosec G404 -- a made-up name or address for the demo
		for i := range 32 {
			statuses = append(statuses, send(fmt.Sprintf("/api/hidden-%d", i), ip, nil, "").Code)
		}
	case "signin":
		ip = fmt.Sprintf("203.0.113.%d", 1+rand.IntN(254)) // #nosec G404 -- a made-up name or address for the demo
		// A new account name each time, so that one run cannot affect the next.
		name := fmt.Sprintf("demo-%d", rand.Uint32()) // #nosec G404 -- a made-up name or address for the demo
		for i := range 14 {
			statuses = append(statuses, send("/api/login", ip, http.Header{"Content-Type": {"application/json"}}, fmt.Sprintf(`{"username":%q,"password":"guess-%d"}`, name, i)).Code)
		}
	default:
		p, ok := demoPayloads[input.Kind]
		if !ok {
			respond(w, 400, "")
			return
		}
		rec := send("/api/products?search="+url.QueryEscape(p), ip, nil, "")
		var body any
		_ = json.Unmarshal(rec.Body.Bytes(), &body)
		writeJSON(w, map[string]any{"status": rec.Code, "source": ip, "request_id": rec.Header().Get("X-Request-ID"), "response": body})
		return
	}
	writeJSON(w, map[string]any{"status": statuses[len(statuses)-1], "source": ip, "statuses": statuses})
}

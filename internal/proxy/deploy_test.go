package proxy

import (
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/Dev384-code/gatekeep/internal/config"
)

func read(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile("../../" + path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// The files for other systems name metrics and actions that must exist here.
func TestDeployFiles(t *testing.T) {
	source := read(t, "internal/proxy/metrics.go")
	for _, name := range regexp.MustCompile(`gatekeep_[a-z_]+`).FindAllString(read(t, "deploy/grafana/dashboards/gatekeep.json"), -1) {
		if !strings.Contains(source, "TYPE "+name) && !strings.Contains(source, `"`+name+`"`) && !strings.Contains(source, "TYPE "+strings.TrimSuffix(name, "_bucket")+" histogram") {
			t.Error("dashboard uses an unknown metric:", name)
		}
	}
	code := read(t, "internal/proxy/detect.go") + read(t, "internal/proxy/proxy.go")
	rules, searches := read(t, "deploy/wazuh/rules.xml"), read(t, "deploy/splunk/savedsearches.conf")
	actions := regexp.MustCompile(`\^([a-z_]+)\$`).FindAllStringSubmatch(rules, -1)
	for _, m := range regexp.MustCompile(`event\.action(?:=| IN \()([a-z_, ]+)`).FindAllStringSubmatch(searches, -1) {
		for _, a := range strings.Split(m[1], ",") {
			actions = append(actions, []string{"", strings.Fields(a)[0]})
		}
	}
	for _, m := range actions {
		if m[1] != "alert" && m[1] != "true" && !strings.Contains(code, `"`+m[1]+`"`) {
			t.Error("unknown action:", m[1])
		}
	}
	for _, path := range []string{"deploy/wazuh/rules.xml", "deploy/wazuh/decoders.xml"} {
		d := xml.NewDecoder(strings.NewReader(read(t, path)))
		for {
			if _, err := d.Token(); err == io.EOF {
				break
			} else if err != nil {
				t.Fatal(path, err)
			}
		}
	}
	for _, name := range []string{"REDIS_PASSWORD", "GATEKEEP_POSTGRES_URL"} {
		t.Setenv(name, "x")
	}
	for _, path := range []string{"gatekeep.yaml", "gatekeep.local.yaml", "gatekeep.storage.yaml"} {
		if _, err := config.Load("../../deploy/" + path); err != nil {
			t.Error(path, err)
		}
	}
}

func TestAdminHosts(t *testing.T) {
	c := testConfig(t, func(http.ResponseWriter, *http.Request) {})
	c.Admin.Hosts = []string{"gateway"}
	h := testGateway(t, c).Admin()
	for host, want := range map[string]int{"gateway:9090": 200, "127.0.0.1:9090": 200, "evil.example": 403} {
		r := httptest.NewRequest("GET", "/metrics", nil)
		r.Host = host
		w := httptest.NewRecorder()
		if h.ServeHTTP(w, r); w.Code != want {
			t.Error(host, w.Code)
		}
	}
}

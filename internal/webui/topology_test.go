package webui

import (
	"encoding/json"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/xmapst/xtun/internal/control"
	"github.com/xmapst/xtun/internal/inbound"
	"github.com/xmapst/xtun/internal/monitor"
)

func TestTopology(t *testing.T) {
	manager := monitor.New()
	_, session := manager.Track(t.Context(), "tcp", inbound.Metadata{TraceID: 1, Entry: "mixed", Proxied: true})
	session.Receive(17)
	s := Server{manager: manager, mixedAddress: "127.0.0.1:7890"}
	handler := s.handler()
	read := func() (data struct {
		MixedAddress string `json:"mixed_address"`
		Network      *control.NetworkTopology
		Paths        []struct {
			monitor.PathSnapshot
			Via []string
		}
	}) {
		t.Helper()
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest("GET", "/api/topology", nil))
		if rec.Code != 200 || rec.Header().Get("Content-Type") != "application/json" {
			t.Fatalf("topology status %d, headers %v", rec.Code, rec.Header())
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &data); err != nil {
			t.Fatal(err)
		}
		return data
	}
	topology := read()
	if topology.MixedAddress != s.mixedAddress || topology.Network != nil || len(topology.Paths) != 3 {
		t.Fatalf("unexpected topology %+v", topology)
	}
	found := false
	for _, path := range topology.Paths {
		if path.ID == "mixed-proxy" {
			found = true
			if path.Active != 1 || path.Traffic.InboundRX != 17 ||
				!reflect.DeepEqual(path.Via, []string{"client", "front-proxy", "mixed", "direct", "target"}) {
				t.Fatalf("unexpected proxy path %+v", path)
			}
		}
	}
	if !found {
		t.Fatal("missing proxy path")
	}
	wan := control.NetworkInterface{Index: 5, Name: "wan0", TC: []string{"ingress", "egress"}}
	s.SetNetworkTopology(control.NetworkTopology{WAN: wan})
	session.Finish()
	topology = read()
	if topology.Network == nil || !reflect.DeepEqual(topology.Network.WAN, wan) {
		t.Fatalf("network = %+v, want WAN %+v", topology.Network, wan)
	}
	for _, path := range topology.Paths {
		if path.Active != 0 || path.ID == "mixed-proxy" && path.Traffic.InboundRX != 17 {
			t.Fatalf("unexpected final path %+v", path)
		}
	}
}

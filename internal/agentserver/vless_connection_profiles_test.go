package agentserver_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ai-workspace-services/xconnect-controller/internal/agentserver"
	"github.com/ai-workspace-services/xconnect-controller/internal/httpapi"
)

type profileTestStore struct {
	*spyStore
	lookupUnavailable bool
}

func (s *profileTestStore) GetUserByID(ctx context.Context, id string) (*agentserver.User, error) {
	if s.lookupUnavailable {
		return nil, errors.New("synthetic identity backend outage")
	}
	return s.spyStore.GetUserByID(ctx, id)
}

func TestAgentNodesJP05ConnectionProfiles(t *testing.T) {
	const (
		jp05       = "jp-xconnect-05.svc.plus"
		otherNode  = "jp-xconnect-virtual-03.svc.plus"
		allowedID  = "11111111-1111-4111-8111-111111111111"
		otherID    = "22222222-2222-4222-8222-222222222222"
		route      = "/api/agent-server/v1/nodes"
		optIn      = "?connection_profiles=1"
		headerName = "Cache-Control"
	)
	h := newTestHarness(t, 0)
	h.store.users = []agentserver.User{
		{ID: "u-allowed", Email: "allow@example.test", Active: true, EmailVerified: true, ProxyUUID: allowedID},
		{ID: "u-other", Email: "other@example.test", Active: true, EmailVerified: true, ProxyUUID: otherID},
	}
	for _, host := range []string{jp05, otherNode} {
		h.store.agents = append(h.store.agents, &agentserver.AgentRecord{
			ID: host, Name: host, Groups: []string{"internal", "resource:free"},
			Healthy: true, LastHeartbeat: &h.now, UpdatedAt: h.now,
		})
		h.store.healthSnaps = append(h.store.healthSnaps, agentserver.NodeHealthSnapshot{
			NodeID: host, Region: "jp", PricingGroup: "free", Healthy: true, SampledAt: h.now,
		})
	}

	path := filepath.Join(t.TempDir(), "profiles.json")
	t.Setenv("XRAY_CONNECTION_PROFILES_FILE", path)
	cfg := agentserver.ServiceConfigFromEnv()
	cfg.NodesCacheTTL = time.Hour
	cfg.Clock = func() time.Time { return h.now }
	store := &profileTestStore{spyStore: h.store}
	router := httpapi.NewRouter(httpapi.Server{
		AgentServer: agentserver.NewService(store, h.registry, h.verifier, cfg),
		Verifier:    h.verifier,
	})
	token := func(user agentserver.User) string {
		return signJWT(t, "accounts-jwt-test", h.jwtPriv, user.ID, user.Email, []string{"user"})
	}
	allowedJWT, otherJWT := token(h.store.users[0]), token(h.store.users[1])
	get := func(path, jwt string, wantStatus int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		if jwt != "" {
			req.Header.Set("Authorization", "Bearer "+jwt)
		}
		resp := httptest.NewRecorder()
		router.ServeHTTP(resp, req)
		if resp.Code != wantStatus {
			t.Fatalf("GET %s got %d, want %d: %s", path, resp.Code, wantStatus, resp.Body.String())
		}
		return resp
	}
	reality := "vless://" + allowedID + "@" + jp05 + ":443?type=tcp&security=reality&flow=xtls-rprx-vision&sni=cover.example.test&pbk=synthetic"
	encrypted := func(variant string) string {
		return "vless://" + allowedID + "@" + jp05 + ":443?type=xhttp&security=tls&flow=xtls-rprx-vision&path=%2Fsplit&encryption=" + variant
	}
	write := func(cipher string) {
		t.Helper()
		entry := map[string]string{"kind": "xhttp-encryption-vision", "uri": encrypted(cipher)}
		doc := map[string]any{"nodes": map[string][]map[string]string{
			" JP-XConnect-05.svc.plus ": {
				{"kind": "raw-reality-vision", "uri": reality},
				entry,
				{"kind": "raw-reality-vision", "uri": reality + "#duplicate-kind"},
			},
			otherNode: {entry},
		}}
		data, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("mlkem768x25519.native.1rtt.synthetic")
	standard := get(route, allowedJWT, http.StatusOK).Body.String()
	if strings.Contains(standard, "connection_profiles") || !strings.Contains(standard, jp05) || !strings.Contains(standard, otherNode) {
		t.Fatal("expected both standard nodes and no optional profile field")
	}
	otherStandard := get(route, otherJWT, http.StatusOK).Body.String()
	for _, cipher := range []string{"mlkem768x25519.native.1rtt.synthetic", "mlkem768x25519plus.native.0rtt.synthetic"} {
		write(cipher)
		resp := get(route+optIn, allowedJWT, http.StatusOK)
		if resp.Header().Get(headerName) != "private, no-store" || resp.Header().Get("X-Cache") != "" {
			t.Fatal("profile-bearing request must recheck access and disallow caching")
		}
		var nodes []agentserver.VlessNode
		if err := json.Unmarshal(resp.Body.Bytes(), &nodes); err != nil {
			t.Fatal(err)
		}
		var found bool
		for i := range nodes {
			node := &nodes[i]
			if node.Address == jp05 {
				found = true
				if len(node.ConnectionProfiles) != 2 || node.ConnectionProfiles[0].URI != reality ||
					node.ConnectionProfiles[1].URI != encrypted(cipher) {
					t.Fatal("expected exactly the two provisioned JP05 profiles")
				}
			} else if len(node.ConnectionProfiles) > 0 {
				t.Fatal("advanced profiles appeared on a non-JP05 node")
			}
			node.ConnectionProfiles = nil
		}
		projected, err := json.Marshal(nodes)
		if !found || err != nil || !bytes.Equal([]byte(standard), projected) {
			t.Fatal("standard payload changed after opting in")
		}
		if next := get(route, allowedJWT, http.StatusOK); next.Body.String() != standard ||
			next.Header().Get("X-Cache") != "HIT" {
			t.Fatal("opt-in request polluted the standard cache")
		}
		other := get(route+optIn, otherJWT, http.StatusOK)
		if other.Body.String() != otherStandard || other.Header().Get("X-Cache") != "HIT" {
			t.Fatal("non-allowlisted account must retain standard response and caching")
		}
	}
	get(route+optIn, "", http.StatusUnauthorized)
	for _, path := range []string{route + "?connection_profiles=0", route + "?connection_profiles=1&connection_profiles=1", "/api/agent/nodes" + optIn} {
		if next := get(path, allowedJWT, http.StatusOK); next.Body.String() != standard {
			t.Fatalf("%s returned advanced profiles without canonical opt-in", path)
		}
	}
	h.store.users[0].Active = false
	get(route+optIn, allowedJWT, http.StatusForbidden)
	h.store.users[0].Active = true

	store.lookupUnavailable = true
	get(route+optIn, allowedJWT, http.StatusInternalServerError)
	if ordinary := get(route, allowedJWT, http.StatusOK); ordinary.Body.String() != standard {
		t.Fatal("identity backend failure should preserve the existing standard cache behavior")
	}
	store.lookupUnavailable = false

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if withdrawn := get(route+optIn, allowedJWT, http.StatusOK); withdrawn.Body.String() != standard {
		t.Fatal("withdrawing the file must immediately omit profiles and retain standard nodes")
	}
}

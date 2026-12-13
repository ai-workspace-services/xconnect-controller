package agentserver

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/url"
	"os"
	"regexp"
	"strings"
)

const (
	vlessConnectionProfileHost     = "jp-xconnect-05.svc.plus"
	maxVlessConnectionProfileBytes = 1 << 20
)

var vlessEncryptionPattern = regexp.MustCompile(
	`^mlkem768x25519(plus)?\.(native|xorpub|random)\.(0rtt|1rtt)\.[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*$`,
)

type vlessConnectionProfile struct {
	Kind string `json:"kind"`
	URI  string `json:"uri"`
}

// matchingProfiles returns only the profiles provisioned for this account and
// an eligible JP05 node. It never grants edge access or issues credentials.
func (resolved *userNodesContext) matchingProfiles(profiles []vlessConnectionProfile) []vlessConnectionProfile {
	if len(profiles) == 0 {
		return nil
	}
	proxyUUID := strings.TrimSpace(resolved.user.ProxyUUID)
	if proxyUUID == "" {
		return nil
	}
	for _, node := range resolved.nodes {
		if canonicalProfileHost(node.Address) != vlessConnectionProfileHost {
			continue
		}
		var relevant []vlessConnectionProfile
		seen := make(map[string]bool, 2)
		for _, profile := range profiles {
			if !seen[profile.Kind] && profile.matches(proxyUUID) {
				relevant = append(relevant, profile)
				seen[profile.Kind] = true
			}
		}
		return relevant
	}
	return nil
}

func canonicalProfileHost(host string) string {
	return strings.ToLower(strings.TrimSpace(host))
}

func readVlessConnectionProfiles(path string) []vlessConnectionProfile {
	file, err := os.Open(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			slog.Warn("could not open VLESS connection profile file")
		}
		return nil
	}
	defer file.Close()

	data, err := io.ReadAll(io.LimitReader(file, maxVlessConnectionProfileBytes+1))
	if err != nil || len(data) > maxVlessConnectionProfileBytes {
		slog.Warn("could not read VLESS connection profile file within size limit")
		return nil
	}
	var document struct {
		Nodes map[string][]vlessConnectionProfile `json:"nodes"`
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&document); err != nil || document.Nodes == nil {
		slog.Warn("invalid VLESS connection profile file")
		return nil
	}
	var trailing json.RawMessage
	if decoder.Decode(&trailing) != io.EOF {
		slog.Warn("unexpected content after VLESS connection profile document")
		return nil
	}
	var profiles []vlessConnectionProfile
	var found bool
	for host, entries := range document.Nodes {
		if canonicalProfileHost(host) != vlessConnectionProfileHost {
			continue
		}
		if found {
			slog.Warn("duplicate JP05 node in VLESS connection profile file")
			return nil
		}
		profiles, found = entries, true
	}
	return profiles
}

func (profile vlessConnectionProfile) matches(proxyUUID string) bool {
	if !strings.HasPrefix(profile.URI, "vless://") || profile.URI != strings.TrimSpace(profile.URI) {
		return false
	}
	uri, err := url.Parse(profile.URI)
	if err != nil || !strings.EqualFold(uri.Hostname(), vlessConnectionProfileHost) || uri.Port() != "443" ||
		uri.User == nil || uri.User.Username() != proxyUUID {
		return false
	}
	if _, hasPassword := uri.User.Password(); hasPassword {
		return false
	}
	query, err := url.ParseQuery(uri.RawQuery)
	if err != nil || query.Get("flow") != "xtls-rprx-vision" {
		return false
	}
	for _, values := range query {
		if len(values) != 1 {
			return false
		}
	}
	switch profile.Kind {
	case "raw-reality-vision":
		network := query.Get("type")
		return (network == "raw" || network == "tcp") && query.Get("security") == "reality" &&
			strings.TrimSpace(query.Get("pbk")) != "" && strings.TrimSpace(query.Get("sni")) != ""
	case "xhttp-encryption-vision":
		return query.Get("type") == "xhttp" && query.Get("security") == "tls" &&
			query.Get("path") == "/split" && vlessEncryptionPattern.MatchString(query.Get("encryption"))
	default:
		return false
	}
}

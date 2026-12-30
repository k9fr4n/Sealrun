package e2e

// Phase-3 reference-server extension: publication surfaces for
// revocation lists, trust-anchor bundles and signed updates,
// plus the compromised-server key inventory. This file is test
// code only, like the rest of the fixture: handlers serve
// bytes the harness set through mutation controls and never
// sign anything. The operator and update private keys never
// enter this server at all (they live in the test-side
// offline-roots fixture), so a compromised-server scenario
// built on signJob can produce job-signed payloads and
// arbitrary injections but cannot produce a valid operator
// authorisation or update manifest.

import (
	"encoding/json"
	"net/http"
)

// compromisedKeyInventory names every private signing key
// stored in the server process: the enrolment CA, the
// job-signing key (the one key a compromised server may
// hold), and the fixture catalogue signer used by harness
// helpers to publish catalogues. Operator and update roots
// are absent by construction; the suite asserts their
// absence so a scenario cannot silently pass because the
// fixture server held a key it must not hold.
func (s *refServer) compromisedKeyInventory() []string {
	return []string{"enrolment-ca", "job-signing", "catalogue-fixture-signer"}
}

// serveRevocationLists sets the envelopes GET /v1/revocations
// will return. Nil clears the surface back to 404.
func (s *refServer) serveRevocationLists(envs [][]byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.servedRevocations = nil
	for _, e := range envs {
		s.servedRevocations = append(s.servedRevocations, append([]byte(nil), e...))
	}
}

// serveTrustBundles sets the per-role bundle envelopes
// GET /v1/trust-anchors will return. Nil clears to 404.
func (s *refServer) serveTrustBundles(bundles map[string][]byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if bundles == nil {
		s.servedBundles = nil
		return
	}
	s.servedBundles = make(map[string][]byte, len(bundles))
	for role, env := range bundles {
		s.servedBundles[role] = append([]byte(nil), env...)
	}
}

// serveUpdateManifest sets the bytes GET
// /v1/update/manifest.json will return. Nil clears to 404.
func (s *refServer) serveUpdateManifest(b []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.servedUpdateManifest = append([]byte(nil), b...)
}

// serveUpdateArtefacts sets the artefact bytes keyed by the
// full request path (for example
// "/v1/update/artefacts/agent-linux-amd64").
func (s *refServer) serveUpdateArtefacts(artefacts map[string][]byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.servedArtefacts = make(map[string][]byte, len(artefacts))
	for path, data := range artefacts {
		s.servedArtefacts[path] = append([]byte(nil), data...)
	}
}

func (s *refServer) handleRevocations(w http.ResponseWriter, r *http.Request) {
	machineID, authed := s.authenticatedMachine(r)
	if !authed {
		s.noteRequest(r.Method, "/v1/revocations", "", http.StatusForbidden)
		s.writeError(w, http.StatusForbidden, "job_wrong_target", "unknown machine certificate")
		return
	}
	s.mu.Lock()
	served := s.servedRevocations
	s.mu.Unlock()
	if served == nil {
		s.noteRequest(r.Method, "/v1/revocations", machineID, http.StatusNotFound)
		s.writeError(w, http.StatusNotFound, "job_invalid", "no revocation lists served")
		return
	}
	lists := make([]json.RawMessage, len(served))
	for i, e := range served {
		lists[i] = append(json.RawMessage(nil), e...)
	}
	s.noteRequest(r.Method, "/v1/revocations", machineID, http.StatusOK)
	writeRefJSON(w, http.StatusOK, map[string]any{
		"protocol_version": "1",
		"lists":            lists,
	})
}

func (s *refServer) handleTrustAnchors(w http.ResponseWriter, r *http.Request) {
	machineID, authed := s.authenticatedMachine(r)
	if !authed {
		s.noteRequest(r.Method, "/v1/trust-anchors", "", http.StatusForbidden)
		s.writeError(w, http.StatusForbidden, "job_wrong_target", "unknown machine certificate")
		return
	}
	s.mu.Lock()
	bundles := s.servedBundles
	s.mu.Unlock()
	if bundles == nil {
		s.noteRequest(r.Method, "/v1/trust-anchors", machineID, http.StatusNotFound)
		s.writeError(w, http.StatusNotFound, "job_invalid", "no trust bundles served")
		return
	}
	raw := make(map[string]json.RawMessage, len(bundles))
	for role, env := range bundles {
		raw[role] = append(json.RawMessage(nil), env...)
	}
	s.noteRequest(r.Method, "/v1/trust-anchors", machineID, http.StatusOK)
	writeRefJSON(w, http.StatusOK, map[string]any{
		"protocol_version": "1",
		"bundles":          raw,
	})
}

func (s *refServer) handleUpdateManifest(w http.ResponseWriter, r *http.Request) {
	machineID, authed := s.authenticatedMachine(r)
	if !authed {
		s.noteRequest(r.Method, "/v1/update/manifest.json", "", http.StatusForbidden)
		s.writeError(w, http.StatusForbidden, "job_wrong_target", "unknown machine certificate")
		return
	}
	s.mu.Lock()
	manifest := append([]byte(nil), s.servedUpdateManifest...)
	s.mu.Unlock()
	if len(manifest) == 0 {
		s.noteRequest(r.Method, "/v1/update/manifest.json", machineID, http.StatusNotFound)
		s.writeError(w, http.StatusNotFound, "job_invalid", "no update manifest served")
		return
	}
	s.noteRequest(r.Method, "/v1/update/manifest.json", machineID, http.StatusOK)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Request-Id", newRefUUIDNoT())
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(manifest)
}

func (s *refServer) handleUpdateArtefact(w http.ResponseWriter, r *http.Request) {
	machineID, authed := s.authenticatedMachine(r)
	if !authed {
		s.noteRequest(r.Method, r.URL.Path, "", http.StatusForbidden)
		s.writeError(w, http.StatusForbidden, "job_wrong_target", "unknown machine certificate")
		return
	}
	s.mu.Lock()
	data, ok := s.servedArtefacts[r.URL.Path]
	s.mu.Unlock()
	if !ok {
		s.noteRequest(r.Method, r.URL.Path, machineID, http.StatusNotFound)
		s.writeError(w, http.StatusNotFound, "job_invalid", "unknown update artefact")
		return
	}
	s.noteRequest(r.Method, r.URL.Path, machineID, http.StatusOK)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Request-Id", newRefUUIDNoT())
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

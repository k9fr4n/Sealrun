package revocation

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
	"github.com/sealrun/sealrun-agent/agent/internal/revocation/verify"
)

// AcceptOutcome is the per-envelope result of a bundle
// acceptance pass, carrying everything the fetch loop needs
// for exactly-one audit entry mapping (amendment I).
type AcceptOutcome struct {
	Index       int
	Accepted    bool
	Idempotent  bool
	Code        string // rejection code when rejected
	Role        string // audit role when known ("" = rejection event)
	SignerKeyID string // "" until the signer identity is verified
	ListVersion uint64 // attempted version when the payload decoded
}

type candidate struct {
	index       int
	raw         []byte
	env         *verify.Envelope
	payload     *verify.Payload
	signerRole  string
	signerPub   ed25519.PublicKey
	payloadHash string
}

// AcceptBundle runs the pinned two-phase acceptance over
// one courier bundle's envelopes (amendment M). Phase 1
// verifies each envelope shell, trust lookup, signature and
// payload structure in bundle order without parsing beyond
// the envelope shell before trust and signature. Phase 2
// rejects duplicate roles (both copies), then per surviving
// envelope applies the signer-revoked check (only now that
// role and signature are known), semantic validation and
// anti-rollback, persisting accepted envelopes before the
// state that references them. The store mutex serialises
// acceptance with emergency reloads and flag updates.
func (s *Store) AcceptBundle(envelopes [][]byte) []AcceptOutcome {
	s.mu.Lock()
	defer s.mu.Unlock()
	outcomes := make([]AcceptOutcome, len(envelopes))
	for i := range outcomes {
		outcomes[i].Index = i
	}
	if s.snapshotLocked().corrupt {
		for i := range outcomes {
			outcomes[i].Code = rejection.CodeTrustStoreInvalid
		}
		return outcomes
	}
	now := s.now()
	var cands []*candidate
	for i, raw := range envelopes {
		reject := func(code string) {
			outcomes[i].Code = code
		}
		env, ok := verify.DecodeEnvelope(raw)
		if !ok {
			reject(rejection.CodeTrustStoreInvalid)
			continue
		}
		if s.cfg.Lookup == nil {
			reject(rejection.CodeTrustStoreInvalid)
			continue
		}
		pub, role, ok := s.cfg.Lookup(env.KeyID)
		if !ok || len(pub) != ed25519.PublicKeySize {
			reject(rejection.CodeTrustStoreInvalid)
			continue
		}
		if !env.Verify(pub) {
			reject(rejection.CodeTrustStoreInvalid)
			continue
		}
		payload, err := verify.DecodePayload(env.Payload)
		if err != nil {
			reject(rejection.CodeTrustStoreInvalid)
			continue
		}
		// Role is known from here (payload decoded and the
		// signature verified); signer identity is recorded
		// for audit correlation.
		outcomes[i].SignerKeyID = env.KeyID
		outcomes[i].ListVersion = payload.ListVersion
		if payload.SignerKeyID != env.KeyID {
			// Signer mismatch: audit as pre-role rejection
			// (Role stays "") but keep the signer for the
			// forensic line.
			reject(rejection.CodeTrustStoreInvalid)
			continue
		}
		if payload.RootRole != role {
			// Cross-role: audited as a pre-role rejection.
			outcomes[i].SignerKeyID = env.KeyID
			reject(rejection.CodeTrustStoreInvalid)
			continue
		}
		outcomes[i].Role = payload.RootRole
		cands = append(cands, &candidate{
			index: i, raw: append([]byte(nil), raw...), env: env,
			payload: payload, signerRole: role, signerPub: pub,
			payloadHash: verify.PayloadSHA256(env.Payload),
		})
	}
	// Phase 2 step 5: duplicate-role detection among
	// phase-1-verified envelopes — both copies rejected.
	counts := map[string]int{}
	for _, c := range cands {
		counts[c.payload.RootRole]++
	}
	survivors := cands[:0]
	seenDup := map[string]bool{}
	for _, c := range cands {
		if counts[c.payload.RootRole] > 1 {
			seenDup[c.payload.RootRole] = true
			outcomes[c.index].Code = rejection.CodeTrustStoreInvalid
			continue
		}
		survivors = append(survivors, c)
	}
	_ = seenDup
	for _, c := range survivors {
		s.acceptCandidate(c, outcomes, now)
	}
	// Own-certificate check after any ca acceptance (the
	// snapshot swap already happened per accepted role).
	s.checkOwnLocked(now)
	return outcomes
}

func (s *Store) snapshotLocked() *snapshot {
	if snap := s.snap.Load(); snap != nil {
		return snap
	}
	return &snapshot{roles: map[string]*acceptedList{}}
}

// acceptCandidate applies phase 2 steps 6–9 for one
// surviving envelope. Caller holds s.mu.
func (s *Store) acceptCandidate(c *candidate, outcomes []AcceptOutcome, now time.Time) {
	i := c.index
	reject := func() { outcomes[i].Code = rejection.CodeTrustStoreInvalid }
	snap := s.snapshotLocked()
	role := c.payload.RootRole
	// Step 6: signer-revoked check against the previously
	// accepted list and the emergency file.
	if al := snap.roles[role]; al != nil && al.set.KeyRevoked(c.env.KeyID) {
		reject()
		return
	}
	if verify.EmergencyEntrySet(snap.emergency, role).KeyRevoked(c.env.KeyID) {
		reject()
		return
	}
	// Step 7: semantic validation.
	if err := c.payload.ValidateSemantics(now); err != nil {
		reject()
		return
	}
	// A ca entry must not name the signer's own raw key id
	// either (its signer_key_id is the certificate DER).
	if role == verify.RoleCA {
		sum := sha256.Sum256(c.signerPub)
		rawID := hex.EncodeToString(sum[:])
		for _, e := range c.payload.Entries {
			if e.KeyID == rawID {
				reject()
				return
			}
		}
	}
	// Step 8: anti-rollback.
	if al := snap.roles[role]; al != nil {
		cur := al.payload.ListVersion
		if c.payload.ListVersion < cur {
			reject()
			return
		}
		if c.payload.ListVersion == cur {
			if c.payloadHash == al.payloadSHA256 {
				outcomes[i].Accepted = true
				outcomes[i].Idempotent = true
				return
			}
			reject()
			return
		}
	}
	// Step 9: persist envelope, then state, then swap.
	envName := role + ".list.json"
	envDir := filepath.Join(s.cfg.StateDir, "revocation")
	if err := writeFileAtomicSync(envDir, envName, c.raw); err != nil {
		s.logLine("revocation persistence failed (previous list kept)")
		reject()
		return
	}
	al := &acceptedList{
		payload: c.payload, payloadSHA256: c.payloadHash,
		signerKeyID: c.env.KeyID,
		signerPub:   append(ed25519.PublicKey(nil), c.signerPub...),
		acceptedAt:  now,
		set:         verify.NewEntrySet(c.payload.Entries),
	}
	next := *snap
	nextRoles := make(map[string]*acceptedList, len(snap.roles)+1)
	for r, v := range snap.roles {
		nextRoles[r] = v
	}
	nextRoles[role] = al
	next.roles = nextRoles
	st := s.stateFromSnapshotLocked(&next)
	// accepted_at must be the acceptance instant for the
	// newly accepted role; stateFromSnapshotLocked renders
	// each role's own acceptedAt.
	if err := s.persistState(st); err != nil {
		s.logLine("revocation state persistence failed (previous list kept)")
		reject()
		return
	}
	s.snap.Store(&next)
	outcomes[i].Accepted = true
}

// RoleEvent returns the audit event name for a role outcome
// ("" maps to the rejection event by the caller).
func RoleEvent(role string) string { return eventForRole(role) }

// UpdateDecision is the pinned sibling-i contract
// (amendment L): pure, no I/O, no fetch, no audit.
type UpdateDecision struct {
	Revoked     bool
	Stale       bool
	ListVersion uint64
	NextUpdate  time.Time
}

// CheckUpdateKey reports the revocation decision for an
// update-manifest signer key_id (raw-key derivation). No
// grace exists for the update role in this query, ever.
func (s *Store) CheckUpdateKey(keyID string, now time.Time) UpdateDecision {
	snap := s.snapshot()
	d := UpdateDecision{}
	if snap == nil || snap.corrupt {
		d.Stale = true
		return d
	}
	d.Revoked = s.IsKeyRevoked(verify.RoleUpdate, keyID)
	if al := snap.roles[verify.RoleUpdate]; al != nil {
		d.ListVersion = al.payload.ListVersion
		d.NextUpdate = al.payload.NextUpdate
		d.Stale = now.After(al.payload.NextUpdate)
	} else {
		d.Stale = true
	}
	return d
}

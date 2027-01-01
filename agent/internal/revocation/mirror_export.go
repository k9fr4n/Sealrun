package revocation

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"

	"github.com/sealrun/sealrun-agent/agent/internal/revocation/verify"
)

// MaxMirrorBytes caps one exported mirror file (the helper's
// mirrored-state cap).
const MaxMirrorBytes = 512 << 10

// ExportMirror renders the accepted revocation envelope for
// role as a helper mirror file (amendment C ceremony export):
// format_version, the exact accepted envelope bytes, the
// signer public key and the payload hash. It re-verifies the
// persisted envelope against the recorded signer and hash
// before exporting; any disagreement exports nothing.
func (s *Store) ExportMirror(role string) ([]byte, bool) {
	snap := s.snapshot()
	if snap == nil || snap.corrupt {
		return nil, false
	}
	al := snap.roles[role]
	if al == nil || al.payload == nil {
		return nil, false
	}
	raw, err := readGuardedFile(s.envelopePath(role), verify.MaxEnvelopeBytes)
	if err != nil {
		return nil, false
	}
	env, ok := verify.DecodeEnvelope(raw)
	if !ok || env.KeyID != al.signerKeyID || !env.Verify(al.signerPub) {
		return nil, false
	}
	if verify.PayloadSHA256(env.Payload) != al.payloadSHA256 {
		return nil, false
	}
	var buf bytes.Buffer
	buf.WriteString(`{"format_version":1,"envelope":`)
	buf.Write(raw)
	fmt.Fprintf(&buf, `,"signer_public_key":%s,"payload_sha256":%q}`+"\n",
		strconvQuote(base64.StdEncoding.EncodeToString(al.signerPub)), al.payloadSHA256)
	out := buf.Bytes()
	if len(out) > MaxMirrorBytes {
		return nil, false
	}
	return out, true
}

func strconvQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

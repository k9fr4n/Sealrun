package auditchain

import "testing"

const fuzzAuditLine = `{"schema_version":2,"ts":"2026-01-01T00:00:00Z","job_id":"","event":"audit_checkpoint","command_id":"audit.checkpoint.genesis","catalogue_version":0,"signer_key_id":"","parameter_names":[],"parameters_sha256":"","status":"success","reason_code":"","exit_code":0,"duration_ms":0,"agent_version":"0.1.0","seq":1,"prev_hash":"0000000000000000000000000000000000000000000000000000000000000000","checkpoint_signature":"","entry_hash":"0000000000000000000000000000000000000000000000000000000000000000"}`

// FuzzAuditLineParse exercises the strict audit entry parser for
// both schemas (agent and helper field sets) and the canonical
// public-key parser.
func FuzzAuditLineParse(f *testing.F) {
	f.Add([]byte(fuzzAuditLine))
	f.Add([]byte("{}"))
	f.Add([]byte(""))
	agent := AgentSchema()
	helperSch := HelperSchema()
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParseLine(agent, data)
		_, _ = ParseLine(helperSch, data)
		_, _ = ParsePublicKey(data)
	})
}

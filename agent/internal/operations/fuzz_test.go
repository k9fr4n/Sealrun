package operations

import "testing"

// FuzzOperationState exercises the strict operations-state
// decoder: no input may panic; every defect is corruption.
func FuzzOperationState(f *testing.F) {
	f.Add([]byte(`{"schema_version":1,"machine_id":"` + testMachineID + `","operations":[]}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(``))
	f.Add([]byte(`{"schema_version":1,"machine_id":"` + testMachineID + `","operations":[{"operation_id":"x"}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = decodeState(data, testMachineID)
	})
}

// FuzzUpdateQueue exercises the strict update-queue decoder.
func FuzzUpdateQueue(f *testing.F) {
	f.Add([]byte(`{"schema_version":1,"machine_id":"` + testMachineID + `","updates":[]}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(``))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = decodeQueue(data, testMachineID)
	})
}

// FuzzOperationAck exercises the strict acknowledgement decoder
// against a fixed sent set: no input may panic.
func FuzzOperationAck(f *testing.F) {
	f.Add([]byte(`{"protocol_version":"1","machine_id":"` + testMachineID + `","batch_id":"` + seqUUID(3) + `","results":[{"operation_id":"` + seqUUID(1) + `","seq":1,"disposition":"accepted"}]}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(``))
	sent := []SentRef{{OperationID: seqUUID(1), Seq: 1}}
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = DecodeAck(data, testMachineID, seqUUID(3), sent)
	})
}

// FuzzUpdateDecode exercises the single-update strict decoder.
func FuzzUpdateDecode(f *testing.F) {
	f.Add([]byte(`{}`))
	f.Add([]byte(``))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = decodeUpdate(data)
	})
}

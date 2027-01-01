package catalogue

// The compiled-in contract for the one sensitive command of
// issue #41, service.restart. A catalogue may only restrict it:
// any widening (lower risk, added platform, looser parameter
// schema, higher timeout or output ceiling) makes the whole
// catalogue invalid at acceptance. The jobs pipeline re-checks
// the same contract for catalogues accepted under an older
// binary.

const (
	// ServiceRestartCommandID is the pinned sensitive command.
	ServiceRestartCommandID = "service.restart"
	// ServiceRestartMaxTimeoutSeconds is the registry cap on the
	// declared catalogue timeout for the command (issue #41:
	// default 30s, maximum 120s declared; dispatch itself is
	// capped at 30s by the helper IPC deadline).
	ServiceRestartMaxTimeoutSeconds = 120
	// ServiceRestartServiceNameMaxLength is the pinned grammar
	// length cap the declared schema must carry exactly.
	ServiceRestartServiceNameMaxLength = 128
)

func serviceRestartContract() Contract {
	minLength, maxLength := 1, ServiceRestartServiceNameMaxLength
	return Contract{
		ID:                  ServiceRestartCommandID,
		SchemaVersion:       1,
		Risk:                RiskSensitive,
		DataSensitivity:     SensitivityOperational,
		Platforms:           []string{"linux", "windows"},
		HelperOperation:     "restart_service",
		TimeoutCapSeconds:   ServiceRestartMaxTimeoutSeconds,
		OutputCapBytes:      16384,
		RateIntervalSeconds: 60,
		RateBurst:           1,
		Parameters: Schema{
			Type: "object",
			Properties: map[string]Property{
				"service_name": {Type: "string", MinLength: &minLength, MaxLength: &maxLength},
			},
			Required: []string{"service_name"},
		},
	}
}

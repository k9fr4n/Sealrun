package catalogue

// The compiled-in contract for the one sensitive command of
// issue #41, service.restart. A catalogue may declare the
// command only in exactly this shape; any divergence (read-only
// risk, missing or extra platform, wider or optional parameter
// schema, looser length bounds, timeout above the registry cap)
// makes the declaration invalid at catalogue acceptance. The
// jobs pipeline re-checks the same predicate for catalogues
// accepted under an older binary, so a divergent declaration is
// never honoured even when acceptance could not detect it.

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

// ValidServiceRestartDeclaration reports whether cmd is an exact
// declaration of service.restart: sensitive risk, platforms
// exactly {linux, windows}, a declared timeout within the
// registry cap, and a parameter schema requiring exactly
// service_name as a string with min_length 1 / max_length 128
// and no other property or constraint. For any other command
// id it returns true (the predicate constrains only
// service.restart).
func ValidServiceRestartDeclaration(cmd Command) bool {
	if cmd.ID != ServiceRestartCommandID {
		return true
	}
	if cmd.Risk != "sensitive" {
		return false
	}
	if len(cmd.Platforms) != 2 {
		return false
	}
	platforms := map[string]bool{}
	for _, p := range cmd.Platforms {
		platforms[p] = true
	}
	if !platforms["linux"] || !platforms["windows"] {
		return false
	}
	if cmd.MaxTimeoutSeconds < 1 || cmd.MaxTimeoutSeconds > ServiceRestartMaxTimeoutSeconds {
		return false
	}
	schema := cmd.Parameters
	if schema.Type != "object" || schema.AdditionalProperties {
		return false
	}
	if len(schema.Properties) != 1 || len(schema.Required) != 1 || schema.Required[0] != "service_name" {
		return false
	}
	prop, ok := schema.Properties["service_name"]
	if !ok {
		return false
	}
	if prop.Type != "string" || prop.Enum != nil || prop.Minimum != nil || prop.Maximum != nil {
		return false
	}
	if prop.MinLength == nil || *prop.MinLength != 1 {
		return false
	}
	if prop.MaxLength == nil || *prop.MaxLength != ServiceRestartServiceNameMaxLength {
		return false
	}
	return true
}

package executor

// ValidateIsolationInput validates a complete, checksummed prototype plan before
// a separate disposable-kernel experiment translates its typed resources. It
// does not grant publication authority or change any controller blocker.
func ValidateIsolationInput(p *Plan, e Environment) error {
	if p == nil {
		return invalid("missing prototype plan")
	}
	if err := validateEnvironment(e); err != nil {
		return err
	}
	c := clone(*p)
	c.Digest = ""
	if p.SchemaVersion != PlanSchema || p.Mode != Mode || p.CanApply || p.Digest != hash(c) || p.EnvironmentDigest != hash(e) || p.NodeID != e.NodeID || p.BootID != e.BootID || p.LeaseID != e.Lease.ID || p.FencingToken != e.Lease.FencingToken {
		return invalid("invalid or unbound isolation input")
	}
	return validateOperations(p, e)
}

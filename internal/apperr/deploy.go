package apperr

// DeployReadinessHeader carries advisory metadata from the deployment API to
// clients. The REST status codes and closed response bodies remain stable.
const DeployReadinessHeader = "Keep-Deploy-Readiness"

const (
	DeployRunnerUnavailable = "runner_unavailable"
	DeployPolicyDenied      = "policy_denied"
	DeployPolicyRuleMissing = "policy_rule_missing"
)

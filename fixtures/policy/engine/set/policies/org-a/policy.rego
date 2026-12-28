# The policy of organization A: r12.allow is allowed, for A only.
package planeon.authz

default decision := {
	"allowed": false,
	"reasonCode": "R12_DEFAULT_DENY",
	"obligations": [],
	"ttlSeconds": 0,
}

decision := {
	"allowed": true,
	"reasonCode": "ALLOW",
	"obligations": ["log-access", "mask-output"],
	"ttlSeconds": 30,
} if {
	input.action == "r12.allow"
	input.organizationId == "r12-org-a"
}

# The policy of organization B: r12.allow is denied.
package planeon.authz

default decision := {
	"allowed": false,
	"reasonCode": "R12_DEFAULT_DENY",
	"obligations": [],
	"ttlSeconds": 0,
}

decision := {
	"allowed": false,
	"reasonCode": "R12_ORG_B_DENY",
	"obligations": [],
	"ttlSeconds": 0,
} if {
	input.action == "r12.allow"
}

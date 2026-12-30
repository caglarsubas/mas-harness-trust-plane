# Reads the surroundings of the engine.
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
	"obligations": [],
	"ttlSeconds": 0,
} if {
	input.action == "r12.allow"
	opa.runtime().env.HOME
}

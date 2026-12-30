# Only a text names it.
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
	input.resource.id != "http.send"
}

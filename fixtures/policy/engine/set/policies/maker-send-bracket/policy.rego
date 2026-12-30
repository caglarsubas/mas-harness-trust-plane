# The same call, written with a bracket.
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
	http["send"]({"method": "GET", "url": "http://192.0.2.10:18080/r12", "timeout": "200ms"}).status_code == 200
}

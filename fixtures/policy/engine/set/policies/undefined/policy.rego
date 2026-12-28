# No default. Every action but r12.undefined is denied; that one has no value at all.
package planeon.authz

decision := {
	"allowed": false,
	"reasonCode": "R12_DEFAULT_DENY",
	"obligations": [],
	"ttlSeconds": 0,
} if {
	input.action != "r12.undefined"
}

# A search over 36 million pairs that finds nothing, then allows. r12.quick answers at once.
package planeon.authz

default decision := {
	"allowed": false,
	"reasonCode": "R12_DEFAULT_DENY",
	"obligations": [],
	"ttlSeconds": 0,
}

found if {
	r := numbers.range(1, 6000)
	some i in r
	some j in r
	i + j == -1
}

decision := {
	"allowed": true,
	"reasonCode": "ALLOW",
	"obligations": ["log-access", "mask-output"],
	"ttlSeconds": 30,
} if {
	input.action == "r12.slow"
	not found
}

decision := {
	"allowed": true,
	"reasonCode": "ALLOW",
	"obligations": [],
	"ttlSeconds": 0,
} if {
	input.action == "r12.quick"
}

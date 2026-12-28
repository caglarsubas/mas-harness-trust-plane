# Looks similar: subnet, network and https are other names. The opa engine is only a word here.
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
	subnet := {"id": 7}
	subnet.id == 7
	network := ["https", "http://r12.invalid/"]
	network[0] == "https"
}

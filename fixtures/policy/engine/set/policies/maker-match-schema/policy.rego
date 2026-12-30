# A schema may name an address.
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
	json.match_schema(input.attributes, {"$ref": "http://192.0.2.10:18080/r12"})[0]
}

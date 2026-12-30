# Version 2: r12.allow is now denied, r12.deny is as in version 1, r12.v2-only is new.
package planeon.authz

default decision := {
	"allowed": false,
	"reasonCode": "R12_DEFAULT_DENY",
	"obligations": [],
	"ttlSeconds": 0,
}

decision := {
	"allowed": false,
	"reasonCode": "R12_V2_DENY",
	"obligations": [],
	"ttlSeconds": 0,
} if {
	input.action == "r12.allow"
}

decision := {
	"allowed": false,
	"reasonCode": "R12_EXPLICIT_DENY",
	"obligations": ["notify-owner"],
	"ttlSeconds": 5,
} if {
	input.action == "r12.deny"
}

decision := {
	"allowed": true,
	"reasonCode": "ALLOW",
	"obligations": ["log-access", "mask-output"],
	"ttlSeconds": 30,
} if {
	input.action == "r12.v2-only"
}

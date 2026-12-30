# Allow, explicit deny, default deny, conflict, built-in error, data, the input's members.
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
}

decision := {
	"allowed": true,
	"reasonCode": "ALLOW",
	"obligations": [],
	"ttlSeconds": 0,
} if {
	input.action == "r12.allow-ttl-0"
}

decision := {
	"allowed": true,
	"reasonCode": "ALLOW",
	"obligations": [],
	"ttlSeconds": 2,
} if {
	input.action == "r12.allow-ttl-2"
}

decision := {
	"allowed": false,
	"reasonCode": "R12_EXPLICIT_DENY",
	"obligations": ["notify-owner"],
	"ttlSeconds": 5,
} if {
	input.action == "r12.deny"
}

# Two values for one complete rule: an evaluation error, never an answer.
decision := {
	"allowed": true,
	"reasonCode": "ALLOW",
	"obligations": [],
	"ttlSeconds": 0,
} if {
	input.action == "r12.conflict"
}

decision := {
	"allowed": false,
	"reasonCode": "R12_CONFLICT_DENY",
	"obligations": [],
	"ttlSeconds": 0,
} if {
	input.action == "r12.conflict"
}

# The built-in fails, so this rule has no value and the default answers.
decision := {
	"allowed": true,
	"reasonCode": "ALLOW",
	"obligations": [],
	"ttlSeconds": 0,
} if {
	input.action == "r12.builtin-error"
	to_number("not-a-number") == 1
}

decision := {
	"allowed": true,
	"reasonCode": "ALLOW",
	"obligations": [],
	"ttlSeconds": 0,
} if {
	input.action == "r12.payload"
	input.attributes.payload == data.r12.payload
}

decision := {
	"allowed": true,
	"reasonCode": "ALLOW",
	"obligations": [],
	"ttlSeconds": 0,
} if {
	input.action == "r12.members"
	object.keys(input) == {"organizationId", "subjectId", "action", "resource", "attributes", "mutation", "policyDigest"}
	object.keys(input.resource) == {"kind", "id"}
	input.mutation == false
	startswith(input.policyDigest, "sha256:")
	count(input.policyDigest) == 71
}

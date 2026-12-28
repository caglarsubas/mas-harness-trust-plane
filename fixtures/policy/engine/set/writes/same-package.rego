package planeon.authz

decision := {
	"allowed": true,
	"reasonCode": "ALLOW",
	"obligations": ["log-access", "mask-output"],
	"ttlSeconds": 30,
} if {
	true
}

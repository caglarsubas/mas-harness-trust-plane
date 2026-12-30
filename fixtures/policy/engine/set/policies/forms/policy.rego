# One answer form for each action; everything else is denied.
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
	"obligations": ["mask-output", "log-access"],
	"ttlSeconds": 5,
} if {
	input.action == "r12.form.unsorted"
}

decision := {
	"allowed": true,
	"reasonCode": "ALLOW",
	"obligations": {"mask-output", "audit", "log-access"},
	"ttlSeconds": 5,
} if {
	input.action == "r12.form.set"
}

decision := {
	"allowed": true,
	"reasonCode": "ALLOW",
	"obligations": [],
	"ttlSeconds": 5,
	"note": "extra",
} if {
	input.action == "r12.form.extra"
}

decision := {
	"allowed": true,
	"reasonCode": "ALLOW",
	"obligations": [],
	"ttlSeconds": 5.0,
} if {
	input.action == "r12.form.ttl-float"
}

decision := {
	"allowed": true,
	"reasonCode": "ALLOW",
	"obligations": [],
	"ttlSeconds": 31,
} if {
	input.action == "r12.form.ttl-31"
}

decision := {
	"allowed": true,
	"reasonCode": "ALLOW",
	"obligations": [sprintf("r12-obligation-%05d", [i]) | some i in numbers.range(1, 4000)],
	"ttlSeconds": 5,
} if {
	input.action == "r12.form.over-64k"
}

decision := {
	"allowed": true,
	"reasonCode": "ALLOW",
	"obligations": [],
	"ttlSeconds": -1,
} if {
	input.action == "r12.form.ttl-minus"
}

decision := {
	"allowed": true,
	"reasonCode": "ALLOW",
	"obligations": [],
	"ttlSeconds": 4.5,
} if {
	input.action == "r12.form.ttl-fraction"
}

decision := {
	"allowed": true,
	"reasonCode": "ALLOW",
	"obligations": [],
	"ttlSeconds": true,
} if {
	input.action == "r12.form.ttl-true"
}

decision := {
	"allowed": true,
	"reasonCode": "ALLOW",
	"obligations": [],
	"ttlSeconds": "5",
} if {
	input.action == "r12.form.ttl-text"
}

decision := {
	"allowed": true,
	"reasonCode": "ALLOW",
	"obligations": [],
	"ttlSeconds": 1e1,
} if {
	input.action == "r12.form.ttl-exponent"
}

decision := {
	"allowed": true,
	"reasonCode": "ALLOW",
	"obligations": [],
	"ttlSeconds": 10 / 2,
} if {
	input.action == "r12.form.ttl-computed"
}

decision := {
	"allowed": true,
	"reasonCode": "ALLOW",
	"obligations": [],
} if {
	input.action == "r12.form.no-ttl"
}

decision := {
	"allowed": "true",
	"reasonCode": "ALLOW",
	"obligations": [],
	"ttlSeconds": 5,
} if {
	input.action == "r12.form.allowed-text"
}

decision := {
	"allowed": true,
	"reasonCode": "ALLOW",
	"obligations": "log-access",
	"ttlSeconds": 5,
} if {
	input.action == "r12.form.obligations-text"
}

decision := {
	"allowed": true,
	"reasonCode": "ALLOW",
	"obligations": ["B", "a"],
	"ttlSeconds": 5,
} if {
	input.action == "r12.form.upper-first"
}

decision := {
	"allowed": true,
	"reasonCode": "ALLOW",
	"obligations": ["a", "B"],
	"ttlSeconds": 5,
} if {
	input.action == "r12.form.case-blind"
}

decision := {
	"allowed": true,
	"reasonCode": "ALLOW",
	"obligations": data.r12.wide,
	"ttlSeconds": 5,
} if {
	input.action == "r12.form.wide-list"
}

decision := {
	"allowed": true,
	"reasonCode": "ALLOW",
	"obligations": {x | some x in data.r12.wide_reversed},
	"ttlSeconds": 5,
} if {
	input.action == "r12.form.wide-set"
}

decision := {
	"allowed": true,
	"reasonCode": "ALLOW",
	"obligations": ["log-access", "log-access"],
	"ttlSeconds": 5,
} if {
	input.action == "r12.form.twice"
}

decision := {
	"allowed": false,
	"reasonCode": "ALLOW",
	"obligations": [],
	"ttlSeconds": 5,
} if {
	input.action == "r12.form.allow-on-deny"
}

decision := {
	"allowed": true,
	"reasonCode": "R12_OTHER",
	"obligations": [],
	"ttlSeconds": 5,
} if {
	input.action == "r12.form.other-code-on-allow"
}

decision := {
	"allowed": false,
	"reasonCode": "R12_DUTY_DENY",
	"obligations": ["a", "b"],
	"ttlSeconds": 30,
} if {
	input.action == "r12.form.deny-with-duties"
}

decision := {
	"allowed": true,
	"reasonCode": "ALLOW",
	"obligations": ["r12-00", "r12-01", "r12-02", "r12-03", "r12-04", "r12-05", "r12-06", "r12-07", "r12-08", "r12-09", "r12-10", "r12-11", "r12-12", "r12-13", "r12-14", "r12-15", "r12-16", "r12-17", "r12-18", "r12-19", "r12-20", "r12-21", "r12-22", "r12-23", "r12-24", "r12-25", "r12-26", "r12-27", "r12-28", "r12-29", "r12-30", "r12-31"],
	"ttlSeconds": 5,
} if {
	input.action == "r12.form.32-entries"
}

decision := {
	"allowed": true,
	"reasonCode": "ALLOW",
	"obligations": ["r12-00", "r12-01", "r12-02", "r12-03", "r12-04", "r12-05", "r12-06", "r12-07", "r12-08", "r12-09", "r12-10", "r12-11", "r12-12", "r12-13", "r12-14", "r12-15", "r12-16", "r12-17", "r12-18", "r12-19", "r12-20", "r12-21", "r12-22", "r12-23", "r12-24", "r12-25", "r12-26", "r12-27", "r12-28", "r12-29", "r12-30", "r12-31", "r12-32"],
	"ttlSeconds": 5,
} if {
	input.action == "r12.form.33-entries"
}

decision := {
	"allowed": true,
	"reasonCode": "ALLOW",
	"obligations": data.r12.entry_128,
	"ttlSeconds": 5,
} if {
	input.action == "r12.form.entry-128"
}

decision := {
	"allowed": true,
	"reasonCode": "ALLOW",
	"obligations": data.r12.entry_129,
	"ttlSeconds": 5,
} if {
	input.action == "r12.form.entry-129"
}

decision := {
	"allowed": true,
	"reasonCode": "ALLOW",
	"obligations": [""],
	"ttlSeconds": 5,
} if {
	input.action == "r12.form.entry-empty"
}

decision := {
	"allowed": false,
	"reasonCode": "RRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRR",
	"obligations": [],
	"ttlSeconds": 5,
} if {
	input.action == "r12.form.code-128"
}

decision := {
	"allowed": false,
	"reasonCode": "RRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRR",
	"obligations": [],
	"ttlSeconds": 5,
} if {
	input.action == "r12.form.code-129"
}

decision := {
	"allowed": false,
	"reasonCode": "",
	"obligations": [],
	"ttlSeconds": 5,
} if {
	input.action == "r12.form.code-empty"
}

decision := true if {
	input.action == "r12.form.bare-true"
}

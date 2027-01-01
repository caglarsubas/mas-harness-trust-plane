# The first access policy. A person may do what data.access lists for that person, in that organization, and may read what
# is open to one of the groups that data.readers lists for that person. Nothing else is allowed.
package planeon.authz

default decision := {
	"allowed": false,
	"reasonCode": "DEFAULT_DENY",
	"obligations": [],
	"ttlSeconds": 0,
}

# One action on one thing. The person stands here by the name that the sign-in service gives. A right to change something
# says "mutation": true; it answers only a question that says so too, and a right that does not say it allows no change.
decision := {
	"allowed": true,
	"reasonCode": "ALLOW",
	"obligations": [],
	"ttlSeconds": 0,
} if {
	some right in data.access[input.organizationId][input.subjectId]
	input.mutation == object.get(right, "mutation", false)
	right.action == input.action
	right.kind == input.resource.kind
	right.id == input.resource.id
}

# Only a list of groups makes a person a reader, an empty one too. Any other entry is a mistake and gives nothing.
reader_groups := groups if {
	groups := data.readers[input.organizationId][input.subjectId]
	is_array(groups)
}

retrieval := {"knowledge.retrieval.search", "knowledge.retrieval.resolve", "knowledge.retrieval.confirm"}

# Who stands among the readers may search at all. The person stands here by the short id.
decision := {
	"allowed": true,
	"reasonCode": "ALLOW",
	"obligations": [],
	"ttlSeconds": 30,
} if {
	input.mutation == false
	input.action in retrieval
	input.resource.kind == "knowledge.search"
	reader_groups
}

# A class of sources, or one document, is open to its reader groups.
decision := {
	"allowed": true,
	"reasonCode": "ALLOW",
	"obligations": [],
	"ttlSeconds": 30,
} if {
	input.mutation == false
	input.action in retrieval
	input.resource.kind in {"knowledge.source-class", "knowledge.document"}
	some group in reader_groups
	group in input.attributes.readerGroups
}

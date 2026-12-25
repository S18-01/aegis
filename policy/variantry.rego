# Admission policy over an Variantry assurance attestation (in-toto predicate
# https://github.com/S18-01/variantry/assurance/v1). Same rules as variantry.attest.admit.
#
# input = {"statement": <in-toto statement>, "subject_sha256": "...", "exceptions": [...], "now_ns": <int>}
package variantry.admission

import rego.v1

max_age_ns := 7 * 24 * 60 * 60 * 1000000000

pred := input.statement.predicate

deny contains "attestation is for a different artifact" if {
	input.subject_sha256
	input.statement.subject[0].digest.sha256 != input.subject_sha256
}

deny contains "scan used an unverified rule pack" if not pred.pack.verified

deny contains "attestation is stale" if {
	input.now_ns - time.parse_rfc3339_ns(pred.timestamp) > max_age_ns
}

deny contains msg if {
	some f in pred.findings
	f.reachable
	f.triage == "exploitable"
	not waived(f)
	msg := sprintf("reachable exploitable finding %s at %s:%d", [f.rule, f.file, f.line])
}

waived(f) if {
	some e in input.exceptions
	e.rule == f.rule
	e.file == f.file
	e.owner != ""
	time.parse_rfc3339_ns(e.expires) > input.now_ns
}

deny contains msg if {
	some o in pred.origin.high
	not origin_waived(o)
	msg := sprintf("dependency origin: %s", [o.why])
}

origin_waived(o) if {
	some e in input.exceptions
	e.check == o.check
	e.owner != ""
	time.parse_rfc3339_ns(e.expires) > input.now_ns
}

deny contains msg if {
	some m in pred.provenance.deny
	msg := sprintf("build provenance: %s", [m])
}

warn contains msg if {
	some m in pred.provenance.warn
	msg := sprintf("build provenance: %s", [m])
}

warn contains "no verified build provenance" if {
	not input.strict
	not pred.provenance
}

deny contains "no verified build provenance" if {
	input.strict
	not pred.provenance
}

# needs_review findings warn; with input.strict (the Enforce stage) they deny.
warn contains msg if {
	not input.strict
	some f in pred.findings
	f.triage == "needs_review"
	msg := sprintf("finding %s at %s:%d needs review", [f.rule, f.file, f.line])
}

deny contains msg if {
	input.strict
	some f in pred.findings
	f.triage == "needs_review"
	msg := sprintf("finding %s at %s:%d needs review (strict)", [f.rule, f.file, f.line])
}

allow if count(deny) == 0

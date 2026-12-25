package variantry.admission_test

import rego.v1

import data.variantry.admission

stmt(findings, verified) := {
	"subject": [{"name": "checkout-api", "digest": {"sha256": "abc"}}],
	"predicate": {"pack": {"verified": verified}, "timestamp": "2026-12-23T12:00:00Z", "findings": findings,
		"provenance": {"verified": true, "deny": [], "warn": []}},
}

now := time.parse_rfc3339_ns("2026-12-24T12:00:00Z")

bad := {"rule": "VRY-yaml-load-B2", "file": "checkout/config.py", "line": 9, "reachable": true, "triage": "exploitable"}

test_clean_allowed if {
	admission.allow with input as {"statement": stmt([], true), "subject_sha256": "abc", "exceptions": [], "now_ns": now}
}

test_reachable_exploitable_denied if {
	not admission.allow with input as {"statement": stmt([bad], true), "subject_sha256": "abc", "exceptions": [], "now_ns": now}
}

test_unreachable_allowed if {
	f := object.union(bad, {"reachable": false})
	admission.allow with input as {"statement": stmt([f], true), "subject_sha256": "abc", "exceptions": [], "now_ns": now}
}

test_owned_exception_waives if {
	ex := [{"rule": bad.rule, "file": bad.file, "owner": "team-checkout", "expires": "2027-01-15T00:00:00Z"}]
	admission.allow with input as {"statement": stmt([bad], true), "subject_sha256": "abc", "exceptions": ex, "now_ns": now}
}

test_expired_exception_denied if {
	ex := [{"rule": bad.rule, "file": bad.file, "owner": "team-checkout", "expires": "2026-12-01T00:00:00Z"}]
	not admission.allow with input as {"statement": stmt([bad], true), "subject_sha256": "abc", "exceptions": ex, "now_ns": now}
}

test_unverified_pack_denied if {
	not admission.allow with input as {"statement": stmt([], false), "subject_sha256": "abc", "exceptions": [], "now_ns": now}
}

test_wrong_subject_denied if {
	not admission.allow with input as {"statement": stmt([], true), "subject_sha256": "zzz", "exceptions": [], "now_ns": now}
}

test_stale_denied if {
	later := time.parse_rfc3339_ns("2027-01-10T00:00:00Z")
	not admission.allow with input as {"statement": stmt([], true), "subject_sha256": "abc", "exceptions": [], "now_ns": later}
}

test_needs_review_warns_then_denies_when_strict if {
	f := object.union(bad, {"triage": "needs_review", "reachable": false})
	admission.allow with input as {"statement": stmt([f], true), "subject_sha256": "abc", "exceptions": [], "now_ns": now}
	count(admission.warn) == 1 with input as {"statement": stmt([f], true), "subject_sha256": "abc", "exceptions": [], "now_ns": now}
	not admission.allow with input as {"statement": stmt([f], true), "subject_sha256": "abc", "exceptions": [], "now_ns": now, "strict": true}
}

test_high_origin_risk_denied if {
	st := object.union(stmt([], true), {"predicate": object.union(stmt([], true).predicate, {"origin": {"high": [{"check": "typosquat", "why": "reqeusts looks like requests"}], "medium": []}})})
	not admission.allow with input as {"statement": st, "subject_sha256": "abc", "exceptions": [], "now_ns": now}
}

test_provenance_drift_denies if {
	st := {"subject": [{"name": "checkout-api", "digest": {"sha256": "abc"}}], "predicate": {"pack": {"verified": true}, "timestamp": "2026-12-23T12:00:00Z", "findings": [],
		"provenance": {"verified": false, "deny": ["version drift: SBOM declares pyyaml 5.3.1, the build used 6.0.3"], "warn": []}}}
	inp := {"statement": st, "subject_sha256": "abc", "exceptions": [], "now_ns": now}
	"build provenance: version drift: SBOM declares pyyaml 5.3.1, the build used 6.0.3" in admission.deny with input as inp
	not admission.allow with input as inp
}

test_missing_provenance_warns_or_denies_when_strict if {
	st := {"subject": [{"name": "checkout-api", "digest": {"sha256": "abc"}}], "predicate": {"pack": {"verified": true}, "timestamp": "2026-12-23T12:00:00Z", "findings": []}}
	inp := {"statement": st, "subject_sha256": "abc", "exceptions": [], "now_ns": now}
	"no verified build provenance" in admission.warn with input as inp
	admission.allow with input as inp
	"no verified build provenance" in admission.deny with input as object.union(inp, {"strict": true})
}

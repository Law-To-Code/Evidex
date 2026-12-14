# Legal logic for the GDPR pack (packs/eu-gdpr.yaml). Run by `ltc evaluate` through OPA.
#
# Input (built by ltc.eval from the inventory and the pack):
#   facts   - law-neutral facts from the inventory (stores, flows, decisions, notice, organisation)
#   checks  - law-neutral check results: {check id: {outcome, confirmed, evidence, detail}}
#   rules   - {rule id: {parameters}} from the pack file
#   classes - {class name: [data category ids]} from the pack's category_classes
#
# Output `result`: a scope decision and, for each rule, what the law says about these facts:
#   applies, not_applicable_reason, failed_on (checks a failure rests on), gaps,
#   passed_on (checks a pass rests on), review (reasons a lawyer must look), and about (the
#   ids of the stores, flows or decisions a failure is about, so the report's evidence lists
#   only those).
# ltc.eval then applies the fixed order: not applicable, failed on confirmed facts, needs
# review, passed. A failure that rests on facts nobody confirmed becomes needs_review there.
package ltc.packs.eu_gdpr

import rego.v1

facts := input.facts

checks := input.checks

transfer_params := input.rules["eu-gdpr/A44-46"].parameters

eea := {c | some c in transfer_params.eea_countries}

adequate := {c | some c in transfer_params.adequacy.countries}

partial := object.get(transfer_params.adequacy, "partial", {})

outcome(cid) := checks[cid].outcome

blank(x) if x == null

blank(x) if x == ""

join(xs) := concat(", ", sort(xs))

result := {
	"scope": scope,
	"rules": {
		"eu-gdpr/A5-1-e": decision(a5_applies, "No personal data category was found in the inventory.", set(), a5_gaps, set(), a5_review, set()),
		"eu-gdpr/A13": decision(a13_applies, "No personal data category was found in the inventory.", a13_failed_on, a13_gaps, a13_passed_on, a13_review, set()),
		"eu-gdpr/A22": decision(a22_applies, "Every decision about a person listed in the inventory has a human step.", a22_failed_on, a22_gaps, set(), a22_review, a22_breaches),
		"eu-gdpr/A32": decision(a32_applies, "No store holding personal data was found in the inventory.", a32_failed_on, a32_gaps, set(), a32_review, a32_about),
		"eu-gdpr/A44-46": decision(xfer_applies, "Every store and recipient in the inventory is in the EEA.", xfer_failed_on, xfer_gaps, set(), xfer_review, {f.id | some f in xfer_breaches}),
	},
}

decision(applies, reason, failed_on, gaps, passed_on, review, about) := {
	"applies": applies,
	"not_applicable_reason": reason,
	"failed_on": sort(failed_on),
	"gaps": sort(gaps),
	"passed_on": sort(passed_on),
	"review": sort(review),
	"about": sort(about),
}

# ------------------------------------------------------------------ territorial scope (Art 3)

eea_establishments := {c | some c in facts.organisation.establishment_countries; eea[c]}

offers := [] if facts.organisation.offers_to == null

else := facts.organisation.offers_to

eea_targets := {c | some c in offers; eea[c]} | {c | some c in facts.subject_countries; eea[c]}

offers_known if facts.organisation.offers_to != null

scope := {
	"applies": "yes",
	"reason": sprintf("The company has an establishment in %s, in the EEA (Art 3(1)).", [join(eea_establishments)]),
	"citation": "Art 3(1)",
	"review_question": null,
} if {
	count(eea_establishments) > 0
}

else := {
	"applies": "needs_review",
	"reason": sprintf("The company has no establishment in the EEA, but aims the service at, or holds data on people in, %s.", [join(eea_targets)]),
	"citation": "Art 3(2)",
	"review_question": "Does the company offer goods or services to people in the EU, or monitor their behaviour there (Art 3(2))? If so, has it named a representative in the EU (Art 27)?",
} if count(eea_targets) > 0

else := {
	"applies": "no",
	"reason": "The company has no establishment in the EEA, does not aim the service at EEA countries, and holds no data on people there.",
	"citation": "Art 3",
	"review_question": null,
} if {
	facts.organisation.establishments_known
	offers_known
	facts.subjects_known
}

else := {
	"applies": "needs_review",
	"reason": "Where the company is established, or which countries it aims the service at, is not yet known.",
	"citation": "Art 3",
	"review_question": "In which countries is the company established, and does it offer goods or services to people in the EU or monitor their behaviour there (Art 3)?",
}

# ------------------------------------------------------------------ Art 5(1)(e) storage limitation

default a5_applies := false

a5_applies if count(facts.categories) > 0

a5_review contains "Art 5(1)(e) sets no fixed period, so whether each period is necessary for its purpose is a judgement."

a5_gaps contains sprintf("No documented period for: %s.", [join(checks["retention.period_documented"].detail.lacking)]) if {
	outcome("retention.period_documented") == "unclear"
}

a5_gaps contains sprintf("Nothing deletes: %s.", [join(checks["retention.deletion_job"].detail.lacking)]) if {
	outcome("retention.deletion_job") == "missing"
}

a5_gaps contains sprintf("Not known what deletes: %s.", [join(checks["retention.deletion_job"].detail.lacking)]) if {
	outcome("retention.deletion_job") == "unclear"
}

# ------------------------------------------------------------------ Art 13 notice at collection

default a13_applies := false

a13_applies if count(facts.categories) > 0

a13_items := input.rules["eu-gdpr/A13"].parameters.required_items

notice_items := {i | some i in object.get(checks["notice.items_present"].detail, "items", [])}

relies_on_interests if {
	some b in facts.bases
	contains(b, "legitimate")
}

relies_on_interests if {
	some b in facts.bases
	contains(b, "6(1)(f)")
}

relies_on_consent if {
	some b in facts.bases
	contains(b, "consent")
}

# A recipient outside the EEA is a transfer. A store hosted outside the EEA may or may not be
# one (it depends on who hosts it), so it adds a review line instead of a required item.
any_transfer if count(xfer_outside_flows) > 0

a13_required contains item.id if {
	some item in a13_items
	item.required_when == "always"
}

a13_required contains "dpo_contact" if facts.organisation.dpo_appointed == true

a13_required contains "legitimate_interests" if relies_on_interests

a13_required contains "recipients" if count(facts.flows) > 0

a13_required contains "transfer_information" if any_transfer

a13_required contains "consent_withdrawal" if relies_on_consent

# Art 13(2)(f) covers decisions referred to in Art 22(1) and (4): solely automated ones.
a13_required contains "automated_decision_logic" if count(solely) > 0

a13_missing := a13_required - notice_items

default already_informed := false

already_informed if facts.notice.already_informed == true

a13_failed_on contains "notice.shown_before_submit" if {
	outcome("notice.shown_before_submit") == "missing"
	not already_informed
}

a13_failed_on contains "notice.items_present" if {
	outcome("notice.items_present") == "found"
	count(a13_missing) > 0
	not already_informed
}

a13_failed_on contains "notice.items_present" if {
	outcome("notice.items_present") == "missing"
	not already_informed
}

a13_gaps contains "No privacy notice was found." if {
	facts.notice == null
	outcome("notice.items_present") == "missing"
}

a13_gaps contains "The notice is not shown before people submit their data." if {
	facts.notice != null
	outcome("notice.shown_before_submit") == "missing"
	not checks["notice.shown_before_submit"].detail.forms
}

a13_gaps contains sprintf("The notice is not shown before people submit their data: no link to it on the page of %s.", [join(forms)]) if {
	outcome("notice.shown_before_submit") == "missing"
	forms := {f | some f in checks["notice.shown_before_submit"].detail.forms}
	count(forms) > 0
}

a13_gaps contains sprintf("The notice leaves out: %s.", [join(a13_missing)]) if {
	outcome("notice.items_present") == "found"
	count(a13_missing) > 0
}

a13_review contains "People are said to already have the information (Art 13(4)); whether that holds is a judgement." if already_informed

a13_review contains "A purpose relies on legitimate interests; whether the notice describes them meaningfully is a judgement (Art 13(1)(d))." if relies_on_interests

a13_review contains "The system makes decisions with no human involved; whether the notice explains the logic and consequences meaningfully is a judgement (Art 13(2)(f))." if count(solely) + count(step_unknown) > 0

a13_review contains "Whether a notice is shown before people submit their data is not known." if outcome("notice.shown_before_submit") == "unclear"

a13_review contains "A store is hosted outside the EEA; if that is a transfer, the notice must say so (Art 13(1)(f))." if {
	count(xfer_outside_stores) > 0
	not any_transfer
}

a13_review contains "What the notice contains is not known." if outcome("notice.items_present") == "unclear"

a13_passed_on := {"notice.shown_before_submit", "notice.items_present"} if {
	outcome("notice.shown_before_submit") == "found"
	outcome("notice.items_present") == "found"
	count(a13_missing) == 0
} else := set()

# ------------------------------------------------------------------ Art 22 automated decisions

special := {c | some name in ["special_categories", "criminal_data"]; some c in object.get(input.classes, name, [])}

solely := [d | some d in facts.decisions; d.human_review_step == false]

step_unknown := [d | some d in facts.decisions; d.human_review_step == null]

default a22_applies := false

a22_applies if count(solely) > 0

a22_applies if count(step_unknown) > 0

a22_applies if not facts.decisions_known

a22_breaches contains d.id if {
	some d in solely
	d.significant_effect == true
	d.contest_channel == false
	d.exception_claimed != "authorised_by_law"
}

a22_failed_on := {"adm.solely_automated_path", "adm.human_review_step", "adm.contest_channel"} if count(a22_breaches) > 0

else := set()

a22_gaps contains sprintf("%s decides with no human step, has legal or similarly significant effects, and gives no way to contest the decision.", [id]) if some id in a22_breaches

a22_review contains "Nobody has said whether the system makes decisions about people with no human involved." if not facts.decisions_known

a22_review contains sprintf("Whether %s has a human step is not known.", [d.id]) if some d in step_unknown

a22_review contains sprintf("Whether %s has legal or similarly significant effects is not confirmed.", [d.id]) if {
	some d in solely
	d.significant_effect != true
}

a22_review contains sprintf("Whether people can give their view on, and contest, %s is not known.", [d.id]) if {
	some d in solely
	d.contest_channel == null
}

a22_review contains sprintf("%s lets people contest it; whether the safeguards are suitable is a judgement (Art 22(3)).", [d.id]) if {
	some d in solely
	d.contest_channel == true
}

a22_review contains sprintf("%s relies on the exception '%s' in Art 22(2); whether it holds is a judgement.", [d.id, d.exception_claimed]) if {
	some d in solely
	not blank(d.exception_claimed)
}

a22_review contains sprintf("%s uses %s, which is special category or criminal data (Art 22(4)).", [d.id, join(hits)]) if {
	some d in solely
	hits := {i | some i in d.inputs; special[i]}
	count(hits) > 0
}

# ------------------------------------------------------------------ Art 32 security

held := [s | some s in facts.stores; s.holds_personal_data == true]

default a32_applies := false

a32_applies if count(held) > 0

# A public store whose contents nobody has confirmed still needs a look.
public_unknown := {s.id | some s in facts.stores; s.holds_personal_data == null; s.public == true}

a32_applies if count(public_unknown) > 0

public_stores := {s.id | some s in held; s.public == true}

a32_failed_on := {"sec.public_buckets"} if count(public_stores) > 0

else := set()

a32_gaps contains sprintf("Readable by anyone without signing in: %s.", [join(public_stores)]) if count(public_stores) > 0

unencrypted := {s.id | some s in held; s.encryption_at_rest == false}

a32_gaps contains sprintf("Not encrypted at rest: %s.", [join(unencrypted)]) if count(unencrypted) > 0

a32_about := public_stores | unencrypted

a32_review contains "Whether the measures are appropriate to the risk is a judgement (Art 32(1))."

a32_review contains sprintf("%s can be read without signing in; whether it holds personal data is not known.", [id]) if {
	some id in public_unknown
}

a32_review contains sprintf("Whether %s can be read without signing in is not known.", [s.id]) if {
	some s in held
	s.public == null
}

a32_review contains sprintf("Whether %s is encrypted at rest is not known.", [s.id]) if {
	some s in held
	s.encryption_at_rest == null
}

# ------------------------------------------------------------------ Art 44-46 transfers

xfer_outside_flows := [f | some f in facts.flows; not blank(f.destination_country); not eea[f.destination_country]]

xfer_outside_stores := [s | some s in held; not blank(s.country); not eea[s.country]]

flows_unknown := [f | some f in facts.flows; blank(f.destination_country)]

stores_unknown := [s | some s in held; blank(s.country)]

default xfer_applies := false

xfer_applies if count(xfer_outside_flows) + count(xfer_outside_stores) > 0

xfer_applies if count(flows_unknown) + count(stores_unknown) > 0

xfer_applies if not facts.recipients_known

xfer_breaches contains f if {
	some f in xfer_outside_flows
	not adequate[f.destination_country]
	blank(f.mechanism)
	blank(f.derogation_claimed)
}

xfer_failed_on := {"xfer.vendor_country", "xfer.mechanism_recorded"} if count(xfer_breaches) > 0

else := set()

xfer_gaps contains sprintf("%s sends data to %s, which is not on the pack's adequacy list (not yet verified), with no safeguard recorded and no derogation claimed.", [f.id, f.destination_country]) if some f in xfer_breaches

xfer_review contains "Nobody has said which outside services receive data from the system." if not facts.recipients_known

xfer_review contains sprintf("The destination country of %s is not known.", [f.id]) if some f in flows_unknown

xfer_review contains sprintf("Where %s is hosted is not known.", [s.id]) if some s in stores_unknown

xfer_review contains sprintf("%s is hosted in %s, outside the EEA; who hosts it and on what ground the data goes there is a judgement.", [s.id, s.country]) if some s in xfer_outside_stores

xfer_review contains sprintf("%s goes to %s, which is on the pack's adequacy list (not yet verified); whether the decision covers this recipient is a judgement%s.", [f.id, f.destination_country, scope_note]) if {
	some f in xfer_outside_flows
	adequate[f.destination_country]
	scope_note := partial_note(f.destination_country)
}

partial_note(c) := sprintf(" (the decision covers only %s)", [partial[c]]) if partial[c]

else := ""

xfer_review contains sprintf("%s relies on '%s'; whether it is in place and effective is a judgement (Art 46).", [f.id, f.mechanism]) if {
	some f in xfer_outside_flows
	not blank(f.mechanism)
}

xfer_review contains sprintf("%s relies on the derogation '%s'; whether it holds is a judgement (Art 49).", [f.id, f.derogation_claimed]) if {
	some f in xfer_outside_flows
	not blank(f.derogation_claimed)
}

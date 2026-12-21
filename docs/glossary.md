# Words used in Evidex

Short explanations of the terms used in the tool, its reports and these guides. The legal terms follow the GDPR. Where the GDPR defines a term, the explanation here is a plain summary, not the legal definition.

## Results

- **Failed**: the tool found confirmed evidence that something the law requires is missing. The finding says exactly what is missing.
- **Needs review**: the tool cannot decide alone, and a lawyer or privacy officer has to look at it. This is a question, not a softer kind of failure.
- **Passed**: the tool found evidence that the control is in place. This is not proof that the system complies with the law.
- **Does not apply** (`not_applicable` in the JSON report): the rule is not relevant to this system, for the reason given.

## Words about the tool

- **Inventory**: the tool's list of the personal data a system holds, where it is stored, where it goes and what it is used for. `evidex discover` writes it as `inventory.yaml`.
- **Evidence**: where the tool saw something, such as a file and line, a setting, or a person's answer. The report never copies the data itself.
- **Confirmed**: a person at the company said a fact is right. Anything the tool has only read in files is a lead until someone confirms it, and a rule cannot fail on it.
- **Check**: one question the tool answers about the system, such as "Can anyone read stored data without signing in?" The answer is Yes, No, Not sure, or Not checked in this version.
- **Rule**: one obligation from a law, such as Article 13 GDPR on the privacy notice, written so the tool can check it.
- **Rule pack**: all the rules for one law, with quotes from the law and a note on how each quote was checked. The GDPR pack is `packs/eu-gdpr.yaml`.
- **Signed off**: a lawyer qualified in that law has reviewed the rule pack. The GDPR pack is not signed off yet, and every finding says so.
- **Quote status**: how a quote from the law was checked. `official_text` means the quote was checked against the official published text. `text_extraction` means a computer compared it with an online copy, and a person still has to check it.
- **OPA (Open Policy Agent)**: a free program that runs the rules. `evidex get-opa` downloads it.
- **Reader**: the part of the tool that reads one kind of file (Python code, Terraform or HTML).
- **Terraform**: a common way to describe cloud setup (storage, databases) in files.
- **Bucket**: a place in the cloud that stores files, such as uploaded CVs.

## Legal words

- **Personal data**: any information about a person who can be identified, such as a name, an e-mail address or a CV.
- **Data subject**: the person the data is about, such as a job applicant.
- **Controller**: the company that decides why and how personal data is used.
- **Processor**: a company that handles personal data only on a controller's instructions, such as a hosting provider.
- **Data protection officer (DPO)**: the person a company names to advise on and watch over data protection.
- **Lawful basis**: the legal reason for using personal data, such as consent or a contract.
- **Privacy notice**: the text that tells people what happens to their data. Article 13 GDPR lists what it must say.
- **Special category data**: sensitive data the GDPR protects more strictly, such as health, religion or ethnic origin (Article 9).
- **Automated decision**: a decision about a person made by a computer with no person involved, such as rejecting an applicant below a score. Article 22 GDPR limits these.
- **EEA (European Economic Area)**: the EU countries plus Iceland, Liechtenstein and Norway. The GDPR's rules on sending data abroad apply to data leaving the EEA.
- **Transfer**: sending personal data to a country outside the EEA.
- **Adequacy decision**: a decision by the European Commission that a country outside the EEA protects personal data well enough (Article 45).
- **Standard contractual clauses**: contract terms approved by the European Commission that make it lawful to send data to another country (Article 46).
- **Derogation**: an exception in Article 49 that allows a transfer in specific cases, such as with the person's explicit consent.
- **Retention period**: how long data is kept before it is deleted. The GDPR sets no fixed period: it must be kept no longer than the purpose requires (Article 5(1)(e)).
- **DPIA (data protection impact assessment)**: a written check of the risks before a high-risk use of data (Article 35).
- **Records of processing**: the company's written list of what personal data it uses and why (Article 30).

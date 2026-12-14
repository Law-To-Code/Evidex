"""HireFlow screening service (made up). PLANTED: eu-gdpr/A22.

Applications whose fit score is below the threshold are rejected with no person involved,
and the rejection e-mail gives no way to ask for a review.
"""

THRESHOLD = 0.4


def screen(application, send_email):
    if application.fit_score < THRESHOLD:
        application.status = "screened_out"
        application.rejection_reason = "Your profile does not match the role."
        send_email(application.candidate.email, "rejection_final")  # no reply-to, no review link
    return application

"""Interview shortlist (made up). Near miss: nothing is planted here.

A low score only flags the application; a recruiter decides every rejection.
"""

SHORTLIST_THRESHOLD = 0.7


def shortlist(application, queue):
    if application.fit_score < SHORTLIST_THRESHOLD:
        application.status = "rejected_pending_review"
        queue.assign_to_recruiter(application)
    return application

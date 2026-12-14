"""Nightly cleanup (made up). PLANTED: eu-gdpr/A5-1-e (flagged for review, cannot fail).

Only CV files are deleted, six months after the application closes. Nothing deletes
candidates, applications, interview notes or health declarations.
"""

from datetime import timedelta

CV_RETENTION = timedelta(days=183)


def run(db, bucket, now):
    for cv in db.cv_files.closed_before(now - CV_RETENTION):
        bucket.delete(cv.cv_path)
        db.cv_files.delete(cv.id)

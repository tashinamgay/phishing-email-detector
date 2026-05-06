# backend/src/pattern_engine/quarantine.py
# Email quarantine system — isolates RED (high risk) emails
# Member: Masaba
#
# HOW QUARANTINE WORKS:
# 1. Risk scorer flags an email as RED
# 2. quarantine_email() saves it to the quarantine collection
# 3. Admin reviews quarantined emails on the Quarantine page
# 4. Admin can release (approve) or keep quarantined emails

from datetime import datetime
from bson import ObjectId
from src.database import get_db
from src.database.collections import QUARANTINE, ANALYSES, new_quarantine


def quarantine_email(analysis_id, raw_content):
    """
    Save a RED email to the quarantine collection.
    Called automatically in dashboard/routes.py when risk_level == 'RED'.
    Skips if email is already quarantined to avoid duplicates.
    """
    db = get_db()

    # Check if already quarantined (prevent duplicates)
    if db[QUARANTINE].find_one({'analysis_id': ObjectId(analysis_id)}):
        return  # already in quarantine, skip

    # Save to quarantine collection
    db[QUARANTINE].insert_one(new_quarantine(analysis_id, raw_content))

    # Also mark the analysis record as quarantined
    db[ANALYSES].update_one(
        {'_id': ObjectId(analysis_id)},
        {'$set': {'is_quarantined': True}}
    )


def release_email(quarantine_id, admin_id):
    """
    Admin releases an email from quarantine after reviewing it.
    Records which admin released it and when.
    """
    db = get_db()
    q  = db[QUARANTINE].find_one({'_id': ObjectId(quarantine_id)})
    if not q:
        return False  # quarantine record not found

    # Mark as released with admin details
    db[QUARANTINE].update_one(
        {'_id': ObjectId(quarantine_id)},
        {'$set': {
            'released_by': ObjectId(admin_id),  # who released it
            'released_at': datetime.utcnow(),   # when released
        }}
    )

    # Update the analysis record to show no longer quarantined
    db[ANALYSES].update_one(
        {'_id': q['analysis_id']},
        {'$set': {'is_quarantined': False}}
    )
    return True


def get_quarantined():
    """
    Return all emails currently in quarantine (not yet released).
    Sorted by quarantine date, newest first.
    """
    return list(get_db()[QUARANTINE].find(
        {'released_by': None}   # only unreleased emails
    ).sort('quarantined_at', -1))

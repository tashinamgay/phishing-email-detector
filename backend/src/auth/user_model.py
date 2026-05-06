# backend/src/auth/user_model.py
# Flask-Login User wrapper for MongoDB documents
# Member: Tashi
#
# WHY THIS EXISTS:
# Flask-Login requires a User class with specific properties
# MongoDB returns plain dicts — this class wraps them so Flask-Login works
# Every time a page loads, Flask-Login calls load_user() which returns a MongoUser

from flask_login import UserMixin
from bson import ObjectId


class MongoUser(UserMixin):
    """
    Wraps a MongoDB user dict so Flask-Login can manage sessions.
    Flask-Login needs: get_id(), is_authenticated, is_active, is_anonymous
    """
    def __init__(self, user_doc):
        # Extract fields from the MongoDB document dict
        self.id           = str(user_doc['_id'])    # convert ObjectId to string
        self.username     = user_doc.get('username', '')
        self.email        = user_doc.get('email', '')
        self.role         = user_doc.get('role', 'analyst')
        self.status       = user_doc.get('status', 'active')
        self.twofa_secret = user_doc.get('twofa_secret')
        self.twofa_enabled= user_doc.get('twofa_enabled', False)

    def get_id(self):
        """Flask-Login uses this to store user ID in the session cookie."""
        return self.id

    @property
    def is_active(self):
        """
        Flask-Login checks this — suspended users cannot log in.
        Returns False for suspended/pending users.
        """
        return self.status == 'active'

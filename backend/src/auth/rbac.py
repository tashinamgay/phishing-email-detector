# backend/src/auth/rbac.py
# Role-Based Access Control (RBAC) decorators
# Member: Tashi
#
# HOW IT WORKS:
# Add @admin_required above any route to restrict it to Admin only
# Example:
#   @app.route('/admin')
#   @admin_required
#   def admin_page(): ...

from functools import wraps
from flask import abort
from flask_login import current_user


def admin_required(f):
    """
    Decorator: blocks anyone who is not an Admin.
    Returns 403 Forbidden if user is not admin.
    Usage: put @admin_required below @login_required on any route
    """
    @wraps(f)
    def decorated(*args, **kwargs):
        # Check user is logged in AND has admin role
        if not current_user.is_authenticated or current_user.role != 'admin':
            abort(403)  # HTTP 403 = Forbidden
        return f(*args, **kwargs)
    return decorated

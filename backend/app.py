# backend/app.py
# Main Flask application entry point
# Run this file to start PhishGuard: python app.py
#
# HOW IT WORKS:
# 1. Loads environment variables from .env file
# 2. Creates Flask app with MongoDB Atlas connection
# 3. Registers all routes (auth + dashboard)
# 4. Starts the web server on http://localhost:5000

import os
from flask import Flask
from flask_login import LoginManager
from flask_bcrypt import Bcrypt
from flask_wtf.csrf import CSRFProtect
from dotenv import load_dotenv   # reads .env file into environment
from bson import ObjectId

from src.database import mongo
from src.auth.user_model import MongoUser

# Load .env file — must be done before accessing os.getenv()
load_dotenv()

# Flask extensions — initialised here, attached to app in create_app()
bcrypt        = Bcrypt()       # password hashing
csrf          = CSRFProtect()  # CSRF token protection on all forms
login_manager = LoginManager() # manages user sessions


def create_app():
    """
    App factory function — creates and configures the Flask application.
    Using a factory makes it easier to test and configure.
    """
    # Point Flask to the frontend folder for HTML templates and static files
    app = Flask(
        __name__,
        template_folder=os.path.join('..', 'frontend', 'templates'),
        static_folder=os.path.join('..', 'frontend', 'static'),
    )

    # ── App Configuration ─────────────────────────────────
    app.config['SECRET_KEY'] = os.getenv('SECRET_KEY', 'dev-change-me')

    # MongoDB Atlas connection string from .env
    mongo_uri = os.getenv('MONGO_URI', '')
    if not mongo_uri:
        raise RuntimeError(
            "\n❌ MONGO_URI not set!\n"
            "Copy .env.example to .env and add your MongoDB Atlas URI.\n"
        )
    app.config['MONGO_URI'] = mongo_uri

    # Maximum file upload size increased to 16MB
    # Needed for ML dataset CSV uploads
    app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024

    # ── Initialise Extensions ─────────────────────────────
    mongo.init_app(app)          # connect to MongoDB Atlas
    bcrypt.init_app(app)         # enable password hashing
    csrf.init_app(app)           # enable CSRF protection on all forms
    login_manager.init_app(app)  # enable session management
    login_manager.login_view = 'auth.login'  # redirect here if not logged in

    # ── Register Blueprints ───────────────────────────────
    # Blueprints group related routes together
    from src.auth.routes import auth_bp           # /auth/login, /auth/register etc.
    from src.dashboard.routes import dashboard_bp  # /, /analyse, /results etc.
    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)

    return app


@login_manager.user_loader
def load_user(user_id):
    """
    Flask-Login calls this on every page request to reload the current user.
    Looks up the user in MongoDB by their ID stored in the session cookie.
    """
    try:
        doc = mongo.db.users.find_one({'_id': ObjectId(user_id)})
        return MongoUser(doc) if doc else None
    except Exception:
        return None  # return None if user not found or ID is invalid


if __name__ == '__main__':
    app = create_app()
    print("\n🛡️  PhishGuard starting...")
    print("📡  Connecting to MongoDB Atlas...")
    print("🌐  Open your browser at: http://localhost:5000\n")
    # debug=True for development only — NEVER use in production!
    app.run(debug=True)
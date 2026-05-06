# backend/src/database/__init__.py
# MongoDB connection setup
# Member: Tashi
#
# PyMongo connects Flask to MongoDB Atlas (cloud database)
# Access database anywhere using: get_db()

from flask_pymongo import PyMongo

mongo = PyMongo()  # MongoDB instance shared across the app

def get_db():
    """Return the MongoDB database — use this in all routes."""
    return mongo.db

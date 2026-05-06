<<<<<<< HEAD
# PhishGuard - Phishing Email Detector
> ICT932 Cybersecurity Assessment 3

---

## Team Members & Task Division

| Member | Role | Responsibilities |
|--------|------|-----------------|
| **Tashi** | Auth & Security Lead | Login, RBAC, 2FA, User Management, MongoDB |
| **Giovanni** | Email Analysis Lead | Email parser, URL checker, Header analysis, Attachment checker |
| **Masaba** | Pattern & Risk Lead | Keywords, Risk scoring, Quarantine, ML classifier |
| **Aditi** | Frontend & DevOps Lead | All HTML pages, CSS, CI/CD pipeline, PDF/CSV export |

---

## Setup Guide

### Step 1 - Get MongoDB Atlas URI
```
1. Go to cloud.mongodb.com
2. Your cluster → Connect → Drivers
3. Copy connection string
4. Add /phishguard_ict932 before the ?
```

### Step 2 - Setup Project
```bash
cd backend
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```

### Step 3 - Create .env
```bash
copy .env.example .env
```
Edit .env:
```
SECRET_KEY=phishguard-secret-2024
MONGO_URI=mongodb+srv://user:pass@cluster.mongodb.net/phishguard_ict932?retryWrites=true&w=majority&appName=Cluster0
FLASK_ENV=development
OPENAI_API_KEY=optional
```

### Step 4 - Run
```bash
python app.py
```
Open: http://localhost:5000

**First user to register = Admin automatically!**
**All other users must be approved by Admin before login.**

---

## Key Features
- MongoDB Atlas cloud database
- First user = Admin
- Admin approves/suspends/deletes users
- New users wait for admin approval
- 2FA with Google Authenticator
- URL + header + attachment analysis
- RED/YELLOW/GREEN risk scoring
- AI explanation of findings
- Auto-quarantine RED emails
- PDF + CSV export
- ML classifier (optional)
- GitHub Actions CI/CD

## Run Tests
```bash
cd backend
pytest tests/ -v
```
=======
# phishing-email-detector
A Flask-based phishing email detection tool with RBAC, 2FA,  URL analysis, pattern matching, and risk scoring. Built with DevSecOps practices.
>>>>>>> d88f4b90884a02cd636954c0779193899a81741f

# backend/src/dashboard/routes.py
# All dashboard page routes - upload, results, quarantine, export
# Member: Aditi (Frontend & DevOps Lead)

import json
import os
import tempfile
from flask import (Blueprint, render_template, request,
                   redirect, url_for, flash, Response)
from flask_login import login_required, current_user
from bson import ObjectId

from src.database import get_db
from src.database.collections import (ANALYSES, LOGIN_LOGS,
                                       QUARANTINE, new_analysis)
from src.email_analysis import analyse_email
from src.email_analysis.ai_explainer import get_ai_explanation
from src.pattern_engine.risk_scorer import score_email
from src.pattern_engine.quarantine import (quarantine_email,
                                            release_email, get_quarantined)
from src.pattern_engine.ml_classifier import (predict, model_exists,
                                               train_model, generate_sample_dataset)
from src.dashboard.reports import generate_pdf, generate_csv
from src.auth.rbac import admin_required

dashboard_bp = Blueprint('dashboard', __name__)


# ── Main Dashboard ────────────────────────────────────────
@dashboard_bp.route('/')
@login_required
def index():
    """Main dashboard showing analysis history and stats."""
    db = get_db()
    if current_user.role == 'admin':
        analyses = list(db[ANALYSES].find().sort('analysed_at', -1))
    else:
        analyses = list(db[ANALYSES].find(
            {'user_id': ObjectId(current_user.id)}).sort('analysed_at', -1))

    total  = len(analyses)
    red    = sum(1 for a in analyses if a['risk_level'] == 'RED')
    yellow = sum(1 for a in analyses if a['risk_level'] == 'YELLOW')
    green  = sum(1 for a in analyses if a['risk_level'] == 'GREEN')

    return render_template('dashboard/dashboard.html',
                           analyses=analyses,
                           total=total, red=red, yellow=yellow, green=green)


# ── Analyse Email ─────────────────────────────────────────
@dashboard_bp.route('/analyse', methods=['GET', 'POST'])
@login_required
def analyse():
    """Upload .eml file or paste raw email text for analysis."""
    if request.method == 'POST':
        raw = ''
        if 'email_file' in request.files and request.files['email_file'].filename:
            raw = request.files['email_file'].read().decode('utf-8', errors='ignore')
        elif request.form.get('email_text', '').strip():
            raw = request.form['email_text']
        else:
            flash('Please upload a .eml file or paste email text.', 'warning')
            return redirect(url_for('dashboard.analyse'))

        # Step 1: Parse email (Giovanni - Email Analysis)
        result = analyse_email(raw)

        # Step 2: Score using pattern engine (Masaba - Pattern Engine)
        scored = score_email(result)

        # Step 3: ML prediction if model is trained (Masaba - ML)
        ml_result = predict(result.get('body_text', ''))

        # Step 4: AI plain-English explanation
        ai_exp = get_ai_explanation(
            scored['risk_level'], scored['risk_score'],
            scored['reasons'],
            result.get('subject', ''),
            result.get('sender', '')
        )

        # Step 5: Save to MongoDB Atlas
        db  = get_db()
        doc = new_analysis(
            user_id       = current_user.id,
            subject       = result.get('subject', 'N/A'),
            sender        = result.get('sender', 'N/A'),
            body          = result.get('body_text', ''),
            risk_level    = scored['risk_level'],
            risk_score    = scored['risk_score'],
            reasons       = scored['reasons'],
            url_count     = len(result.get('all_urls', [])),
            sus_url_count = len(result.get('suspicious_urls', [])),
            attach_count  = len(result.get('attachments', [])),
            ai_explanation= ai_exp,
        )
        if ml_result:
            doc['ml_prediction'] = ml_result

        inserted = db[ANALYSES].insert_one(doc)

        # Step 6: Auto-quarantine RED (high risk) emails
        if scored['risk_level'] == 'RED':
            quarantine_email(str(inserted.inserted_id), raw)

        return redirect(url_for('dashboard.results',
                                aid=str(inserted.inserted_id)))

    return render_template('dashboard/analyse.html')


# ── Results Page ──────────────────────────────────────────
@dashboard_bp.route('/results/<aid>')
@login_required
def results(aid):
    """Show detailed analysis results for one email."""
    db     = get_db()
    record = db[ANALYSES].find_one({'_id': ObjectId(aid)})
    if not record:
        flash('Analysis not found.', 'danger')
        return redirect(url_for('dashboard.index'))
    if current_user.role != 'admin' and str(record['user_id']) != current_user.id:
        flash('Access denied.', 'danger')
        return redirect(url_for('dashboard.index'))
    return render_template('dashboard/results.html',
                           record=record, aid=aid,
                           reasons=record.get('reasons', []))


# ── Quarantine (Admin only) ───────────────────────────────
@dashboard_bp.route('/quarantine')
@login_required
@admin_required
def quarantine():
    """Admin view of all quarantined RED emails."""
    return render_template('dashboard/quarantine.html',
                           quarantined=get_quarantined())


@dashboard_bp.route('/quarantine/release/<qid>', methods=['POST'])
@login_required
@admin_required
def release(qid):
    """Admin releases an email from quarantine after review."""
    release_email(qid, current_user.id)
    flash('Email released from quarantine.', 'success')
    return redirect(url_for('dashboard.quarantine'))


# ── ML Classifier (Admin only) ───────────────────────────
@dashboard_bp.route('/ml-train', methods=['GET', 'POST'])
@login_required
@admin_required
def ml_train():
    """Admin uploads dataset to train the ML phishing classifier."""
    result = None

    if request.method == 'POST':
        action = request.form.get('action', 'train')

        if action == 'sample':
            # Use Windows-compatible temp folder (not /tmp/ which is Linux only)
            path  = os.path.join(tempfile.gettempdir(), 'sample_phishing.csv')
            count = generate_sample_dataset(path)
            result = train_model(path)
            if 'status' in result:
                result['note'] = (
                    f'Trained on {count} sample emails. '
                    f'Upload real Nazario dataset for better accuracy.'
                )

        elif action == 'train':
            # Train on uploaded CSV dataset
            if 'dataset' not in request.files or not request.files['dataset'].filename:
                flash('Please upload a CSV file.', 'danger')
                return redirect(url_for('dashboard.ml_train'))
            f    = request.files['dataset']
            # Windows-compatible temp path
            path = os.path.join(tempfile.gettempdir(), f'phishing_{f.filename}')
            f.save(path)
            result = train_model(path)

    return render_template('dashboard/ml_train.html',
                           result=result, model_exists=model_exists())


# ── Export PDF ────────────────────────────────────────────
@dashboard_bp.route('/export/pdf/<aid>')
@login_required
def export_pdf(aid):
    """Download analysis result as PDF report."""
    db     = get_db()
    record = db[ANALYSES].find_one({'_id': ObjectId(aid)})
    if not record:
        flash('Not found.', 'danger')
        return redirect(url_for('dashboard.index'))
    return Response(
        generate_pdf(record),
        mimetype='application/pdf',
        headers={'Content-Disposition': f'attachment; filename=phishguard_{aid[:8]}.pdf'}
    )


# ── Export CSV ────────────────────────────────────────────
@dashboard_bp.route('/export/csv')
@login_required
def export_csv():
    """Download all analyses as CSV file."""
    db = get_db()
    if current_user.role == 'admin':
        analyses = list(db[ANALYSES].find())
    else:
        analyses = list(db[ANALYSES].find(
            {'user_id': ObjectId(current_user.id)}))
    return Response(
        generate_csv(analyses),
        mimetype='text/csv',
        headers={'Content-Disposition': 'attachment; filename=phishguard_analyses.csv'}
    )


# ── Admin Security Panel ──────────────────────────────────
@dashboard_bp.route('/admin/security')
@login_required
@admin_required
def security_panel():
    """Admin dashboard: login monitoring and suspicious activity."""
    db       = get_db()
    attempts = list(db[LOGIN_LOGS].find().sort('timestamp', -1).limit(100))

    # Aggregate failed logins per username using MongoDB pipeline
    pipeline = [
        {'$match':  {'success': False}},
        {'$group':  {'_id': '$username', 'cnt': {'$sum': 1}}},
        {'$sort':   {'cnt': -1}},
    ]
    failed = list(db[LOGIN_LOGS].aggregate(pipeline))
    return render_template('dashboard/admin_security.html',
                           attempts=attempts, failed=failed)
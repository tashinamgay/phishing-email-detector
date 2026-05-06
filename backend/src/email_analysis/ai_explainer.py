# backend/src/email_analysis/ai_explainer.py
# AI plain-English explanation of phishing analysis results
# Member: Giovanni
#
# Uses OpenAI GPT-3.5 to explain findings in simple language
# If no API key is set, falls back to rule-based explanation
# This makes results understandable to non-technical users

import os

try:
    from openai import OpenAI
    OPENAI_AVAILABLE = True
except ImportError:
    OPENAI_AVAILABLE = False


def get_ai_explanation(risk_level, risk_score, reasons, subject, sender):
    """
    Generate a plain-English explanation of the analysis results.
    Tries OpenAI API first, falls back to rule-based if not available.
    """
    api_key = os.getenv('OPENAI_API_KEY', '')

    # Use fallback if no valid API key configured
    if not api_key or api_key == 'your-openai-api-key-here' or not OPENAI_AVAILABLE:
        return _rule_based_explanation(risk_level, risk_score, reasons)

    try:
        client = OpenAI(api_key=api_key)

        # Build a clear prompt for GPT
        reasons_text = '\n'.join(f'- {r}' for r in reasons[:10]) if reasons else '- No suspicious indicators'

        prompt = f"""You are a cybersecurity expert explaining a phishing email analysis to a non-technical user.

Email Analysis Results:
- Subject: {subject or 'Unknown'}
- Sender: {sender or 'Unknown'}
- Risk Level: {risk_level}
- Risk Score: {risk_score}/100

Detected Indicators:
{reasons_text}

Provide:
1. A clear 2-3 sentence summary of whether this email is dangerous
2. Top 2-3 reasons it was flagged (in simple language)
3. What the user should do next

Keep under 200 words. Use simple language."""

        response = client.chat.completions.create(
            model='gpt-3.5-turbo',    # cheapest and fastest model
            messages=[
                {'role': 'system', 'content': 'You are a helpful cybersecurity assistant.'},
                {'role': 'user',   'content': prompt}
            ],
            max_tokens=300,    # limit response length to save API credits
            temperature=0.7,   # slight creativity for natural language
        )
        return response.choices[0].message.content.strip()

    except Exception:
        # If API call fails for any reason, use fallback
        return _rule_based_explanation(risk_level, risk_score, reasons)


def _rule_based_explanation(risk_level, risk_score, reasons):
    """
    Fallback explanation when OpenAI is not available.
    Uses risk level and score to generate a relevant message.
    """
    if risk_level == 'RED':
        summary = (
            f"This email is HIGH RISK (score: {risk_score}/100) and is very likely a phishing attempt. "
            "Do NOT click any links, open attachments, or reply. Delete this email immediately."
        )
    elif risk_level == 'YELLOW':
        summary = (
            f"This email is SUSPICIOUS (score: {risk_score}/100) and shows some phishing indicators. "
            "Be very careful. Verify the sender through official channels before taking any action."
        )
    else:
        summary = (
            f"This email appears SAFE (score: {risk_score}/100) with no major phishing indicators. "
            "Standard caution is still recommended — never share passwords or financial details via email."
        )

    # Add top 3 specific findings to the explanation
    if reasons:
        top = reasons[:3]
        details = ' Key findings: ' + '; '.join(
            r.split('] ', 1)[-1] if ']' in r else r for r in top
        ) + '.'
        summary += details

    return summary

# backend/src/email_analysis/attachment.py
# Checks email attachments for dangerous file types
# Member: Giovanni
#
# Phishing emails often include malicious attachments:
# - Executables (.exe, .bat) that run malware directly
# - Scripts (.js, .vbs, .ps1) that execute code
# - Macros (.docm, .xlsm) that run when Office file opens
# - Archives (.zip) that hide malicious files inside
# - Double extensions (invoice.pdf.exe) to trick users

# File types that can directly execute malicious code
DANGEROUS = ['.exe','.bat','.cmd','.com','.js','.vbs','.vbe',
             '.wsf','.ps1','.jar','.scr','.pif','.hta','.dll','.msi']

# File types that are suspicious but not always dangerous
SUSPICIOUS = ['.zip','.rar','.7z','.tar','.gz',  # compressed — may hide malware
              '.docm','.xlsm','.pptm',            # Office files with macros enabled
              '.iso','.img']                       # disk images


def check_attachments(attachments):
    """
    Check list of attachment filenames for dangerous types.
    Returns list of dicts: [{'filename': ..., 'severity': ..., 'reason': ...}]
    """
    findings = []
    for fn in attachments:
        fl = fn.lower()  # lowercase for case-insensitive comparison

        # Check for directly dangerous file types
        for ext in DANGEROUS:
            if fl.endswith(ext):
                findings.append({
                    'filename': fn,
                    'severity': 'HIGH',
                    'reason':   f'Executable file ({ext}) can run malicious code'
                })
                break  # stop checking once we found a match

        else:
            # Check for suspicious but not immediately dangerous types
            for ext in SUSPICIOUS:
                if fl.endswith(ext):
                    findings.append({
                        'filename': fn,
                        'severity': 'MEDIUM',
                        'reason':   f'Compressed/macro file ({ext}) may hide malware'
                    })
                    break

        # Check for double extension trick
        # e.g. "invoice.pdf.exe" — looks like a PDF but is actually an executable
        parts = fl.split('.')
        if len(parts) > 2 and f'.{parts[-1]}' in DANGEROUS:
            findings.append({
                'filename': fn,
                'severity': 'HIGH',
                'reason':   'Double extension detected — file disguised as safe type'
            })

    return findings

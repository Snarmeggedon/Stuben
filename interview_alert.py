"""Interview alert: pop up ONLY when a recruiter/employer replies about an interview.

Reads vetted-safe mail metadata (subject/snippet) only; suspicious/junk bodies are never opened.
Mail flagged by vetting is surfaced only when its sender matches a company you already applied to.
"""
import json
import re
import subprocess
import time
from email.utils import parseaddr
from pathlib import Path

from email_digest import ALERT_SENDERS, is_job_status
from email_vetting import SAFE, vet_messages

BASE = Path(__file__).resolve().parent
STATE_FILE = BASE / 'interview_alert_state.json'
LOG_FILE = BASE / 'interview_alert.log'

INTERVIEW_PHRASES = (
    'interview', 'phone screen', 'phone call', 'screening call', 'would like to speak', 'would like to talk',
    'would like to schedule', 'like to set up a', 'schedule a call', 'schedule a time', 'schedule a meeting',
    'your availability', 'available for a call', 'available to chat', 'reaching out about', 'reaching out regarding',
    'reaching out to you', 'introductory call', 'intro call', 'meet with our', 'speak with you', 'chat with you',
)
NOT_INTERVIEW = (
    'thank you for applying', 'thanks for applying', 'received your application', 'application has been received',
    'application was sent', 'application is under review', 'profile is currently under review',
    'interview tips', 'interview questions', 'interview prep', 'ace your interview', 'practice interview',
    'jobs similar', 'new jobs', 'jobs you might like', 'job matches', 'is hiring', 'job alert', 'resume optimization',
    'new roles', 'apply now', 'saved jobs',
)
NEWSLETTER_SENDERS = ALERT_SENDERS + ('newsletter', 'noreply@linkedin', 'jobalerts', 'talenthop', 'cleared2hire')
GENERIC_DOMAINS = {
    'gmail.com', 'yahoo.com', 'outlook.com', 'hotmail.com', 'icims.com', 'linkedin.com', 'indeed.com',
    'greenhouse.io', 'lever.co', 'myworkday.com', 'workday.com', 'smartrecruiters.com', 'ashbyhq.com',
    'jobvite.com', 'taleo.net', 'ziprecruiter.com', 'glassdoor.com', 'handshake.com', 'google.com',
}


def _text(msg):
    return f"{msg.get('subject', '')} {msg.get('snippet', '')}".lower()


def is_interview_reply(msg):
    sender = msg.get('from', '').lower()
    text = _text(msg)
    if any(s in sender for s in NEWSLETTER_SENDERS) or any(p in text for p in NOT_INTERVIEW):
        return False
    return any(p in text for p in INTERVIEW_PHRASES)


def _org(msg):
    """Return (registrable domain, normalized display name) of the sender."""
    name, addr = parseaddr(msg.get('from', ''))
    labels = addr.rsplit('@', 1)[-1].lower().split('.') if '@' in addr else []
    domain = '.'.join(labels[-2:]) if len(labels) >= 2 else ''
    name = re.split(r'\s+@\s+|\s+at\s+', name.lower())[0].strip()
    return domain, name


def is_application_confirmation(msg):
    text = _text(msg)
    return is_job_status(msg) and any(
        p in text for p in ('thank you for applying', 'thanks for applying', 'received your application',
                            'application has been received', 'application was sent', 'your application'))


def learn_applications(messages, state):
    for msg in messages:
        if is_application_confirmation(msg):
            domain, name = _org(msg)
            if domain and domain not in GENERIC_DOMAINS and domain not in state['applied_domains']:
                state['applied_domains'].append(domain)
            if name and domain not in GENERIC_DOMAINS and name not in state['applied_names'] and len(name) > 3:
                state['applied_names'].append(name)


def find_alerts(messages, state):
    """Return [(kind, msg)] for new interview replies and flagged mail from companies you applied to."""
    alerts = []
    seen = set(state['alerted_ids'])
    for msg, verdict in vet_messages(messages):
        if msg['id'] in seen:
            continue
        if verdict['verdict'] == SAFE:
            if is_interview_reply(msg):
                alerts.append(('interview', msg))
        else:
            domain, name = _org(msg)
            if (domain and domain in state['applied_domains']) or (name and name in state['applied_names']):
                alerts.append(('flagged', msg))
    return alerts


def _title(kind, msg):
    sender = parseaddr(msg.get('from', ''))[0] or msg.get('from', '')
    if kind == 'flagged':
        return f"Flagged email from a company you applied to (NOT opened)\n{sender}: {msg.get('subject', '')}"
    return f"Interview response!\n{sender}: {msg.get('subject', '')}"


def show_popup(text):
    safe = text.replace('"', "'").replace("'", "''")
    script = ("Add-Type -AssemblyName System.Windows.Forms; "
              f"[System.Windows.Forms.MessageBox]::Show('{safe}','Stuben interview alert') | Out-Null")
    flags = getattr(subprocess, 'CREATE_NO_WINDOW', 0) | getattr(subprocess, 'CREATE_NEW_PROCESS_GROUP', 0)
    subprocess.Popen(['powershell', '-NoProfile', '-WindowStyle', 'Hidden', '-Command', script],
                     creationflags=flags, close_fds=True)


def load_state(path=STATE_FILE):
    state = {'last_check': None, 'alerted_ids': [], 'applied_domains': [], 'applied_names': []}
    if Path(path).exists():
        state.update(json.loads(Path(path).read_text(encoding='utf-8')))
    return state


def save_state(state, path=STATE_FILE):
    state['alerted_ids'] = state['alerted_ids'][-1000:]
    Path(path).write_text(json.dumps(state, indent=1), encoding='utf-8')


def run_check(scan, state, popup=show_popup, now=None):
    """scan(query) -> messages. Silent when nothing matches. Returns the alerts shown."""
    now = int(now or time.time())
    if state['last_check'] is None:
        learn_applications(scan('newer_than:30d -in:sent -in:trash'), state)
        since = now - 3 * 86400
    else:
        since = state['last_check'] - 3600
    messages = scan(f'(in:inbox OR in:spam) after:{since}')
    learn_applications(messages, state)
    alerts = find_alerts(messages, state)
    for kind, msg in alerts:
        popup(_title(kind, msg))
        state['alerted_ids'].append(msg['id'])
    state['last_check'] = now
    return alerts


def main(state_path=STATE_FILE):
    from gmail_integration import GmailIntegration

    state = load_state(state_path)
    gmail = GmailIntegration()

    def scan(query):
        return gmail.scan_messages(query=query, limit=100, include_attachments=False)['messages']

    try:
        alerts = run_check(scan, state)
        save_state(state, state_path)
        return alerts
    except Exception as exc:  # stay silent for the user; keep a log for troubleshooting
        LOG_FILE.open('a', encoding='utf-8').write(f'{time.ctime()}: {exc}\n')
        return []

"""Create Windows pop-up reminders (scheduled tasks) for appointments and interview requests."""
import hashlib
import subprocess
from datetime import datetime, timedelta

PREFIX = 'Stuben Reminder '


def _task_name(appt, label):
    digest = hashlib.sha1(f"{appt['title']}|{appt['date']}|{appt.get('time')}".encode()).hexdigest()[:8]
    return f'{PREFIX}{digest} {label}'


def plan_reminders(appt, now):
    """Return [(label, fire_time, message)] for a dated appointment; past times are skipped."""
    if not appt.get('date'):
        if 'interview' in appt['title'].lower():
            return [('interview-request', now + timedelta(minutes=2),
                     f"Interview request - check your email: {appt['title'][:80]}")]
        return []
    day = datetime.strptime(appt['date'], '%Y-%m-%d')
    if appt.get('time'):
        start = datetime.strptime(f"{appt['date']} {appt['time']}", '%Y-%m-%d %H:%M')
        shown = start.strftime('%a %b %d at %I:%M %p').replace(' 0', ' ')
        times = [('day-before', start - timedelta(days=1), 'tomorrow'),
                 ('hour-before', start - timedelta(hours=1), 'in 1 hour')]
    else:
        shown = day.strftime('%a %b %d')
        times = [('day-before', day - timedelta(hours=16), 'tomorrow'),
                 ('morning-of', day + timedelta(hours=8), 'today')]
    name = appt['title'][:80]
    return [(label, fire, f'{name} - {when} ({shown})') for label, fire, when in times if fire > now]


def _register(task_name, fire, message):
    safe = message.replace("'", "''").replace('"', '')
    script = (
        f"$cmd = \"Add-Type -AssemblyName System.Windows.Forms; "
        f"[System.Windows.Forms.MessageBox]::Show('{safe}','Stuben reminder')\"; "
        f"$a = New-ScheduledTaskAction -Execute powershell.exe -Argument \"-WindowStyle Hidden -Command `\"$cmd`\"\"; "
        f"$t = New-ScheduledTaskTrigger -Once -At ([datetime]'{fire:%Y-%m-%d %H:%M:%S}'); "
        f"$t.EndBoundary = ([datetime]'{fire:%Y-%m-%d %H:%M:%S}').AddHours(12).ToString('s'); "
        f"$s = New-ScheduledTaskSettingsSet -StartWhenAvailable -DeleteExpiredTaskAfter (New-TimeSpan -Hours 1); "
        f"Register-ScheduledTask -TaskName '{task_name}' -Action $a -Trigger $t -Settings $s -Force | Out-Null"
    )
    subprocess.run(['powershell', '-NoProfile', '-Command', script], check=True, capture_output=True)


def existing_tasks():
    out = subprocess.run(['powershell', '-NoProfile', '-Command',
                          f"(Get-ScheduledTask -TaskName '{PREFIX}*' -ErrorAction SilentlyContinue).TaskName"],
                         capture_output=True, text=True)
    return {line.strip() for line in out.stdout.splitlines() if line.strip()}


def schedule_reminders(appointments, now=None):
    """Register pop-ups that don't exist yet. Returns the list of (task_name, fire, message) created."""
    now = now or datetime.now()
    have = existing_tasks()
    created = []
    for appt in appointments:
        for label, fire, message in plan_reminders(appt, now):
            name = _task_name(appt, label)
            if name in have:
                continue
            _register(name, fire, message)
            created.append((name, fire, message))
    return created

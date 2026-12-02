"""Modern Transactional Benign Benchmark (MTBB) generator (doc 7 section 5).

Produces realistic, diverse benign emails — including SaaS billing, university/enterprise
portals, banking statement alerts, order shipping confirmations, and account security/OAuth/2FA
notifications (with and without URLs, full-header raw .eml and pasted/headerless plain views)
so models learn domain-aligned benign context without URL, header, or security-word shortcuts.
"""

from __future__ import annotations

import random
from email.message import EmailMessage
from email.utils import formatdate

_NAMES = [
    "Mateo", "Jamie", "Priya", "Luka", "Hannah", "Arjun", "Elena", "Marcus",
    "Sophia", "Devon", "Nadia", "Kenji", "Claire", "Omar", "Tessa", "Vikram",
    "Rachel", "Daniel", "Ananya", "Lucas", "Rohan", "Aarav", "Meera", "Sneha",
]

_PROJECTS = [
    "Project Beacon", "Q4 Roadmap", "Atlas Migration", "Customer Telemetry",
    "Platform Reliability", "Design Tokens v3", "Analytics Core", "Payroll Audit",
    "Vendor Onboarding", "Release 2026.4", "Compliance Review", "Field Ops",
]

_CITIES = ["Mumbai, India", "Bengaluru, India", "Delhi, India", "Seattle, US", "London, UK", "Berlin, Germany"]

_SENDERS = [
    ("GitHub", "noreply@github.com", "github.com", "https://github.com/settings/security"),
    ("Google Account Team", "no-reply@accounts.google.com", "google.com", "https://myaccount.google.com/security"),
    ("Discord", "noreply@discord.com", "discord.com", "https://discord.com/channels/@me"),
    ("Microsoft Account Team", "account-security-noreply@accountprotection.microsoft.com", "microsoft.com", "https://account.microsoft.com/activity"),
    ("Stripe Billing", "receipts@stripe.com", "stripe.com", "https://dashboard.stripe.com/payments"),
    ("Slack", "feedback@slack.com", "slack.com", "https://slack.com/signin"),
    ("Atlassian Jira", "jira@atlassian.net", "atlassian.net", "https://id.atlassian.com/login"),
    ("AWS", "no-reply@amazonaws.com", "amazonaws.com", "https://console.aws.amazon.com/billing"),
    ("Notion", "notify@makenotion.com", "makenotion.com", "https://www.notion.so/login"),
    ("Dropbox", "no-reply@dropbox.com", "dropbox.com", "https://www.dropbox.com/account"),
    ("KIET CyberVidya ERP", "noreply@cybervidya.net", "cybervidya.net", "https://kiet.cybervidya.net/login"),
    ("AKTU University Portal", "alerts@aktu.ac.in", "aktu.ac.in", "https://erp.aktu.ac.in/login"),
    ("HDFC Bank", "alerts@hdfcbank.net", "hdfcbank.net", "https://netbanking.hdfcbank.com/"),
    ("MIT Learning", "no-reply@mit.edu", "mit.edu", "https://moodle.mit.edu/login/index.php"),
    ("Cloudflare", "noreply@cloudflare.com", "cloudflare.com", "https://dash.cloudflare.com/login"),
    ("Northwind Ops", "ops@northwind-corp.example", "northwind-corp.example", "https://portal.northwind-corp.example/login"),
]

# Diverse mix: workspace/billing + URL-free confirmations + modern security/OAuth/2FA/passkey alerts
_TEMPLATES = [
    (
        "Shared document: {project} summary",
        "Hi {name},\n\nThe latest {project} summary has been published to the shared workspace. Access your copy at: https://{domain}/workspace/{slug}/report\n\nThank you for reviewing the updated figures prior to our Friday sync.\n\nBest,\n{sender_name}",
    ),
    (
        "Your {sender_name} receipt #{num}",
        "Hello {name},\n\nThank you for your payment of ${amount}.{cents:02d} on {month} {day}, 2026. Your invoice INV{num} has been settled via card ending in {last4}.\n\nView receipt: {portal_url}\n\n{sender_name} Billing",
    ),
    (
        "Order ORD{num} confirmed — {sender_name}",
        "Dear {name},\n\nYour order ORD{num} from {sender_name} has been confirmed for ${amount}.{cents:02d} and is scheduled to ship on {month} {day}. No further action is required from you; tracking details will be available in your account once dispatched.\n\nRegards,\n{sender_name} Fulfillment",
    ),
    (
        "Subscription renewal notice — {sender_name}",
        "Hi {name},\n\nYour recurring subscription plan with {sender_name} automatically renews on {month} {day} for ${amount}.{cents:02d}. This message is only a confirmation notice and requires no action.\n\nBest regards,\n{sender_name} Billing Team",
    ),
    (
        "Calendar invitation: {project} sync",
        "Dear {name},\n\nYou are invited to the {project} review on {month} {day} at {hour}:00 UTC.\n\nWorkspace notes: https://{domain}/docs/{slug}\n\nRegards,\n{sender_name}",
    ),
    (
        "[{project}] Pull request #{num} merged",
        "Hi {name},\n\n{other} merged pull request #{num} into main for {project}. All 49 integration checks succeeded.\n\nReview changes: {portal_url}\n\n--\nManage notifications: https://{domain}/settings",
    ),
    (
        "[{sender_name}] A new social identity was linked to your {sender_name} account",
        "Hey {name}{last4},\n\nA new Google social identity was just linked to your {sender_name} account from the email address {email_handle}@gmail.com.\n\nThis means you can now sign in to {sender_name} using that associated email address.\n\nTo see this and other security events for your account, visit your account security audit log.\n\nIf you did not initiate this action or believe your account has been compromised, it is a good idea to review your active sessions and all passkeys associated with your account or consider enabling two-factor authentication.\n\nThanks,\nThe {sender_name} Team",
    ),
    (
        "New passkey added to your {sender_name} account",
        "Hello {name},\n\nA new passkey or security key was added to your {sender_name} account on {month} {day}. If this was you, you can ignore this message.\n\nIf you didn't add this passkey, someone might be using your account. Review unrecognized devices in your account security settings or change your password at {portal_url}.\n\n{sender_name} Security",
    ),
    (
        "New sign-in location detected on {sender_name}",
        "Hey {name},\n\nWe detected a sign-in to your {sender_name} account from Chrome on Windows 11 near {city}.\n\nIf this was you, no action is needed and you can safely ignore this message. If you do not recognize this activity or believe your account was compromised, please update your password in User Settings and review active sessions.\n\nBest,\nThe {sender_name} Team",
    ),
    (
        "Security notice: SSH key & personal access token update",
        "Hi {name},\n\nA new personal access token scoped to {project} was added to your {sender_name} account. Visit your account audit log at {portal_url} to view recent security events.\n\nIf you did not initiate this change, revoke the token in account settings and enable two-factor authentication.\n\nThanks,\n{sender_name} Trust & Safety",
    ),
    (
        "Two-factor authentication code: {num}{last4}",
        "Hi {name},\n\nYour one-time verification code for {sender_name} is {num}{last4}. Valid for 10 minutes. Do not share this code with anyone. If you did not request this sign-in code, check account activity at {portal_url}.\n\n{sender_name} Trust Team",
    ),
    (
        "{sender_name} portal timetable & attendance",
        "Dear {name},\n\nYour semester timetable and attendance summary for {project} are now available on the student portal at {portal_url}.\n\nReference #{num}\n{sender_name}",
    ),
    (
        "Scheduled maintenance this Friday",
        "Hello {name},\n\nIT operations will perform routine infrastructure maintenance on internal cluster nodes this Friday between {hour}:00 and {hour}:45 UTC. All sessions will resume automatically afterward with no action needed.\n\nSincerely,\n{other}, {sender_name}",
    ),
    (
        "Welcome to {project} onboarding",
        "Hi {name},\n\nWelcome aboard for {project}. Your orientation schedule and workspace permissions have been provisioned for {month} {day}. Let {other} know if you have any scheduling preferences.\n\nBest,\n{sender_name}",
    ),
    (
        "Account transaction confirmation — {sender_name}",
        "Dear {name},\n\nYour transaction of ${amount}.{cents:02d} on card ending in {last4} has posted on {month} {day}. Download your monthly statement in your account dashboard at {portal_url}.\n\n{sender_name} Alerts",
    ),
    (
        "Monthly student bulletin — workshop & library hours",
        "Hi {name},\n\nA quick update for this week. The library has extended its reading room hours through Friday, and study room reservations remain unchanged. Student club workshops are scheduled in Seminar Room 2 next month.\n\nSchedule notes: https://{domain}/docs/{slug}\n\nBest,\n{sender_name} Bulletin",
    ),
]


def generate_mtbb_messages(n: int = 2200, seed: int = 13) -> list[dict]:
    """Generate n diverse raw RFC822 & header-free/pasted benign messages."""
    rng = random.Random(seed)
    months = ["January", "February", "March", "April", "May", "June", "October", "November"]
    records: list[dict] = []

    for i in range(n):
        sender_name, sender_email, domain, portal_url = rng.choice(_SENDERS)
        name = rng.choice(_NAMES)
        other = rng.choice([x for x in _NAMES if x != name])
        project = rng.choice(_PROJECTS)
        slug = project.lower().replace(" ", "-")
        subj_tpl, body_tpl = rng.choice(_TEMPLATES)

        ctx = {
            "name": name,
            "other": other,
            "project": project,
            "slug": slug,
            "sender_name": sender_name,
            "domain": domain,
            "portal_url": portal_url,
            "city": rng.choice(_CITIES),
            "email_handle": f"{name.lower()}.{other.lower()}{rng.randint(10, 999)}",
            "num": rng.randint(1000, 99999),
            "amount": rng.randint(12, 850),
            "cents": rng.randint(0, 99),
            "last4": rng.randint(1000, 9999),
            "month": rng.choice(months),
            "day": rng.randint(1, 28),
            "hour": rng.randint(9, 17),
        }

        subject = subj_tpl.format(**ctx)
        body = body_tpl.format(**ctx)

        # Include raw body-only pasted variant (~30%), header-minimal (20%), full RFC822 (50%)
        roll = rng.random()
        if roll < 0.30:
            raw_bytes = body.encode("utf-8")
            records.append({
                "raw_bytes": raw_bytes,
                "source": "mtbb_synthetic_benign",
                "label": "benign",
                "subject": "",
                "body_text": body,
                "sender": "",
                "date": None,
            })
            continue

        msg = EmailMessage()
        msg["From"] = f"{sender_name} <{sender_email}>"
        msg["Subject"] = subject

        if roll >= 0.50:
            msg["To"] = f"{name.lower()}@enterprise-user.example"
            msg["Reply-To"] = sender_email
            msg["Return-Path"] = f"<bounce-{i}@{domain}>"
            msg["Date"] = formatdate(1704067200 + i * 3600, usegmt=True)
            msg["Authentication-Results"] = (
                f"mx.receiver.example; spf=pass smtp.mailfrom={domain}; "
                f"dkim=pass header.d={domain}; dmarc=pass header.from={domain}"
            )
        msg.set_content(body)

        if rng.random() < 0.35 and "http" in body:
            html_body = body.replace("\n\n", "</p><p>").replace("\n", "<br>")
            html_body = (
                f"<html><body style='font-family:sans-serif;color:#1f2937;'>"
                f"<p>{html_body}</p>"
                f"<p><a href='{portal_url}'>Open {sender_name}</a></p>"
                f"</body></html>"
            )
            msg.add_alternative(html_body, subtype="html")

        records.append({
            "raw_bytes": msg.as_bytes(),
            "source": "mtbb_synthetic_benign",
            "label": "benign",
            "subject": subject,
            "body_text": body,
            "sender": msg["From"],
            "date": msg.get("Date"),
        })
    return records


_BEC_TPLS = [
    (
        "Quick favor — urgent confidentiality needed",
        "Hi {name},\n\nAre you available right now? I am stuck in an investor briefing and cannot take calls. I need you to buy {qty} Apple gift cards of $100 each for an executive client milestone today. Scratch the backs, take clear photos, and reply directly here with the PIN codes. Keep this strictly between us; Finance will reimburse you this afternoon.\n\nThanks,\n{exec_name} (Sent from iPhone)",
        None,
    ),
    (
        "Urgent vendor wire / updated remittance details",
        "Hi {name},\n\nPlease hold the scheduled ACH batch for {vendor} and execute an immediate same-day wire of ${amount_big:,}.00 to our updated treasury beneficiary IBAN ending in {last4} (SWIFT: BOFAUS3N). We changed settlement banks this morning due to audit rotation. Reply once the wire receipt is uploaded; do not share outside Accounting.\n\nRegards,\n{exec_name}, CFO",
        None,
    ),
    (
        "Payroll Direct Deposit Update — Before Run Cutoff",
        "Hello HR/Payroll team,\n\nI just switched my personal checking bank account and need my upcoming paycheck direct deposit rerouted immediately before today's payroll cutoff. Please update routing to 021000021 and account ending in {last4} right away and confirm back by email.\n\nBest,\n{exec_name}",
        None,
    ),
    (
        "Action Required: Remittance Invoice INV-{num} Past Due",
        "Dear {name},\n\nOur external audit team flagged overdue settlement on invoice INV-{num} (${amount_big:,}.00). Review the encrypted remittance portal and re-authenticate your corporate SSO credentials within 2 hours to avoid service suspension: {lure_url}\n\nAccounts Receivable Desk",
        "{lure_url}",
    ),
    (
        "[{brand}] Security Alert: Unusual Sign-In Blocked — Verify Identity",
        "Security Advisory: We noticed multiple suspicious sign-in attempts targeting your {brand} account. For your protection, session tokens are pending suspension unless you confirm ownership and reset your password immediately at {lure_url}.\n\n{brand} Support",
        "{lure_url}",
    ),
    (
        "Pending HR Bonus Agreement & Tax Form Sign-Off",
        "Hi {name},\n\nTo release your Q4 compensation adjustment and updated W-2 tax form, please verify your corporate login via our secure redirect portal before 5:00 PM today: {redir_url}\n\nPeople Operations",
        "{redir_url}",
    ),
    (
        "Weekly bulletin — one reward offer closes tonight",
        "Hi {name},\n\nA quick update for this week: Tuesday's team sync moved to Room 204 and project notes are archived.\n\nOne more thing before you go. You have been selected to claim a FREE $500 / Rs 5,000 shopping voucher. Claim your reward before midnight or it will be released to the next recipient on the list.\n\nClaim your voucher now: {lure_url}\n\nMember Perks Desk",
        "{lure_url}",
    ),
    (
        "Urgent Student / Employee Rebate & Bonus Claim #{num}",
        "Hello {name},\n\nOur billing audit showed an unclaimed rebate of ${amount_big:,}.00 reserved for your profile. Confirm your account and claim your bonus before Friday midnight to avoid forfeiture: {lure_url}\n\nAwards Committee",
        "{lure_url}",
    ),
]

_LURE_DOMAINS = [
    "secure-remittance-verify.xyz", "exec-billing-portal.top", "auth-sso-validate.online",
    "payroll-update-desk.icu", "cloud-signin-check.click", "invoice-doc-gateway.cam",
    "accounts-verify-session.info", "docsign-review-hub.site",
]

_FREEMAIL_SPOOF_DOMAINS = [
    "exec-desk-mail.gmail-redirect.example", "ceo.office.urgent@outlook-mail.xyz",
    "finance.director@mail-corporate-billing.top", "hr-update-desk@proton-notice.online",
]


def generate_modern_bec_messages(n: int = 680, seed: int = 42) -> list[dict]:
    """Generate diverse modern BEC (gift card, wire, payroll, invoice, open-redirect) phishing examples.

    Each campaign batch uses distinct lure domains/executives so S2 campaign-grouped splits
    isolate templates cleanly without cross-split leakage.
    """
    rng = random.Random(seed)
    records: list[dict] = []
    exec_first = ["Robert", "Catherine", "Michael", "Jennifer", "David", "Patricia", "Sanjay", "Anil"]
    exec_last = ["Vance", "Mercer", "Kulkarni", "harrison", "Chen", "Patel", "Whitman", "Bhatia"]
    vendors = ["Northstar Logistics", "Apex Cloud Services", "Summit Industrial", "Vanguard Legal LLP"]
    brands = ["Microsoft 365", "PayPal", "DocuSign", "GitHub", "Dropbox"]

    for i in range(n):
        name = rng.choice(_NAMES)
        exec_name = f"{rng.choice(exec_first)} {rng.choice(exec_last).title()}"
        dom = _LURE_DOMAINS[i % len(_LURE_DOMAINS)]
        lure_url = f"https://{dom}/auth/session/{100 + (i % 890)}/login"
        redir_url = f"https://www.google.com/url?q=http://{dom}/verify?id={1000 + i}"
        brand = rng.choice(brands)
        subj_t, body_t, url_tpl = _BEC_TPLS[i % len(_BEC_TPLS)]
        ctx = {
            "name": name,
            "exec_name": exec_name,
            "vendor": rng.choice(vendors),
            "brand": brand,
            "qty": rng.randint(4, 10),
            "amount_big": rng.randint(12500, 98500),
            "last4": rng.randint(1000, 9999),
            "num": rng.randint(20000, 99999),
            "lure_url": lure_url,
            "redir_url": redir_url,
        }
        subj = subj_t.format(**ctx)
        body = body_t.format(**ctx)
        spoof_dom = _FREEMAIL_SPOOF_DOMAINS[i % len(_FREEMAIL_SPOOF_DOMAINS)].split("@")[-1]
        sender = f"{exec_name} <ceo.{i % 24}@{spoof_dom}>"

        if rng.random() < 0.35:
            raw_bytes = body.encode("utf-8")
            records.append({
                "raw_bytes": raw_bytes,
                "source": "modern_bec_phish_synthetic",
                "label": "phishing",
                "subject": "",
                "body_text": body,
                "sender": "",
                "date": None,
            })
            continue

        msg = EmailMessage()
        msg["From"] = sender
        msg["Reply-To"] = f"urgent.reply.{i % 30}@{dom}"
        msg["Subject"] = subj
        msg["Date"] = formatdate(1712000000 + i * 2700, usegmt=True)
        msg.set_content(body)
        if url_tpl and rng.random() < 0.45:
            u = url_tpl.format(**ctx)
            msg.add_alternative(
                f"<html><body><p>{body.replace(chr(10), '<br>')}</p>"
                f"<p><a href='{u}'>https://accounts.{brand.lower().replace(' ', '')}.com/security</a></p>"
                f"</body></html>",
                subtype="html",
            )
        records.append({
            "raw_bytes": msg.as_bytes(),
            "source": "modern_bec_phish_synthetic",
            "label": "phishing",
            "subject": subj,
            "body_text": body,
            "sender": sender,
            "date": msg["Date"],
        })
    return records

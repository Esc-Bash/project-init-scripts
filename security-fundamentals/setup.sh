#!/usr/bin/env bash
# setup.sh: prepare a fresh escbash VM for "Cybersecurity Fundamentals",
# project 2 (case 2412, phishing and malware triage).
#
# Runs on: the learner's linux-devops-basic VM, as root.
# Touches: installs the yara and mpack packages (Ubuntu apt), and writes the
#          case mailbox to /root/secf/case-2412/mailbox/ (7 .eml files).
# Safe to run again: it rewrites the mailbox with the same bytes and never
# touches the learner's own files in /root/secf/case-2412/.
#
# Every mail, address, domain and attachment below is made up. IP addresses
# come from RFC 5737 and domains from RFC 2606. The "malicious" attachments
# are harmless HTML pages with a fake sign-in form; nothing here runs code.
#
#   curl -fsSL https://raw.githubusercontent.com/Esc-Bash/project-init-scripts/main/security-fundamentals/setup.sh | bash
set -euo pipefail

CASE_DIR="${SECF_CASE_DIR:-/root/secf/case-2412}"
BOX="$CASE_DIR/mailbox"

if [ "${SECF_SKIP_APT:-0}" != 1 ]; then
  if ! command -v yara >/dev/null 2>&1 || ! command -v munpack >/dev/null 2>&1; then
    echo "==> Installing yara and mpack from Ubuntu's package repository"
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq yara mpack >/dev/null
  fi
fi

mkdir -p "$BOX"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

# ---- attachments (plain text, written byte for byte) ----
cat > "$TMP/invoice_88213.html" <<'ATT'
<!DOCTYPE html>
<!-- escbash training sample for case 2412. Harmless: a fake sign-in form. -->
<html><head><title>Invoice 88213 - Secure View</title></head>
<body>
<p>This invoice is protected. Sign in with your work email to view it.</p>
<form action="http://203.0.113.66/collect.php" method="post">
<input name="email" placeholder="Work email">
<input name="password" type="password" placeholder="Password">
<button type="submit">View invoice</button>
</form>
<script>var kit = "pz77-docview-kit";</script>
</body></html>
ATT
cat > "$TMP/payment_details.html" <<'ATT'
<!DOCTYPE html>
<!-- escbash training sample for case 2412. Harmless: a fake sign-in form. -->
<html><head><title>New bank details - Secure View</title></head>
<body>
<p>Sign in to see the new bank details for the supplier payment.</p>
<form action="http://198.51.100.150/c.php" method="post">
<input name="email" placeholder="Work email">
<input name="password" type="password" placeholder="Password">
<button type="submit">Show details</button>
</form>
<script>var kit = "pz77-docview-kit";</script>
</body></html>
ATT
cat > "$TMP/invoice_4471.pdf" <<'ATT'
%PDF-1.4
% escbash training sample: a tiny text stand-in for a real invoice PDF.
1 0 obj << /Type /Catalog >> endobj
Invoice 4471 - Supplier Ltd - 12 x Blue mug, 9.50 EUR each - Total 114.00 EUR
Bank: unchanged. Pay to the account in your supplier record.
%%EOF
ATT
cat > "$TMP/agenda.txt" <<'ATT'
Team lunch, Friday 18 December 2026, 12:30, room Banyan

1. Q4 wins
2. New password manager training next week (please sign in once before it)
3. Holiday on-call plan
ATT
cat > "$TMP/survey.html" <<'ATT'
<!DOCTYPE html>
<html><head><title>Staff survey 2026</title></head>
<body>
<p>How happy are you with your tools? This survey takes 3 minutes.</p>
<form action="https://surveys.example/s/examplecorp-2026" method="post">
<input name="email" placeholder="Work email (optional)">
<textarea name="comments"></textarea>
<button type="submit">Send</button>
</form>
</body></html>
ATT

# part <boundary> <content-type> <file>: one base64 attachment part
part() {
  printf -- '--%s\nContent-Type: %s; name="%s"\nContent-Disposition: attachment; filename="%s"\nContent-Transfer-Encoding: base64\n\n' \
    "$1" "$2" "$(basename "$3")" "$(basename "$3")"
  base64 -w 76 "$3"
  printf '\n'
}

# ---- m01: legitimate, internal CI notice ----
cat > "$BOX/m01-build-passed.eml" <<'EML'
Return-Path: <ci@examplecorp.example>
Received: from ci-01.examplecorp.example (ci-01.examplecorp.example [192.0.2.10])
    by mx1.examplecorp.example (Postfix) with ESMTPS id 0A11C400A1
    for <dana.kim@examplecorp.example>; Mon, 14 Dec 2026 07:58:02 +0000 (UTC)
Authentication-Results: mx1.examplecorp.example;
    spf=pass smtp.mailfrom=examplecorp.example;
    dkim=pass header.d=examplecorp.example;
    dmarc=pass header.from=examplecorp.example
From: "CI" <ci@examplecorp.example>
To: <dana.kim@examplecorp.example>
Subject: [shop-api] build 431 passed on main
Date: Mon, 14 Dec 2026 07:58:00 +0000
Message-ID: <build-431.shop-api@ci-01.examplecorp.example>
MIME-Version: 1.0
Content-Type: text/plain; charset=UTF-8

Build 431 of shop-api passed. Deployed to staging.
Logs: https://ci.examplecorp.example/job/shop-api/431/console
EML

# ---- m02: phishing, lookalike supplier, malicious attachment ----
{
cat <<'EML'
Return-Path: <accounts@supp1ier.example>
Received: from mail.supp1ier.example (mail.supp1ier.example [203.0.113.45])
    by mx1.examplecorp.example (Postfix) with ESMTPS id 2B42D400B7
    for <dana.kim@examplecorp.example>; Mon, 14 Dec 2026 08:41:07 +0000 (UTC)
Authentication-Results: mx1.examplecorp.example;
    spf=pass smtp.mailfrom=supp1ier.example;
    dkim=pass header.d=supp1ier.example;
    dmarc=pass header.from=supp1ier.example
From: "Supplier Ltd Accounts" <accounts@supp1ier.example>
To: <dana.kim@examplecorp.example>
Subject: OVERDUE: invoice 88213, pay today to avoid a late fee
Date: Mon, 14 Dec 2026 08:41:01 +0000
Message-ID: <88213.reminder@mail.supp1ier.example>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="m02-b"

--m02-b
Content-Type: text/plain; charset=UTF-8

Hello Dana,

Invoice 88213 is now 30 days overdue. Open the attached secure invoice
and pay today, or a late fee of 15% is added tomorrow.

Accounts, Supplier Ltd

EML
part m02-b text/html "$TMP/invoice_88213.html"
printf -- '--m02-b--\n'
} > "$BOX/m02-overdue-invoice-88213.eml"

# ---- m03: legitimate, real supplier, clean attachment ----
{
cat <<'EML'
Return-Path: <billing@supplier.example>
Received: from mail.supplier.example (mail.supplier.example [192.0.2.25])
    by mx1.examplecorp.example (Postfix) with ESMTPS id 3C53E400C2
    for <dana.kim@examplecorp.example>; Mon, 14 Dec 2026 09:05:44 +0000 (UTC)
Authentication-Results: mx1.examplecorp.example;
    spf=pass smtp.mailfrom=supplier.example;
    dkim=pass header.d=supplier.example;
    dmarc=pass header.from=supplier.example
From: "Supplier Ltd Billing" <billing@supplier.example>
To: <dana.kim@examplecorp.example>
Subject: Invoice 4471 for your December order
Date: Mon, 14 Dec 2026 09:05:40 +0000
Message-ID: <inv-4471@mail.supplier.example>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="m03-b"

--m03-b
Content-Type: text/plain; charset=UTF-8

Hello,

Please find invoice 4471 attached. Payment is due in 30 days to the
account in your supplier record. Our bank details have not changed.

Supplier Ltd Billing

EML
part m03-b application/pdf "$TMP/invoice_4471.pdf"
printf -- '--m03-b--\n'
} > "$BOX/m03-invoice-4471.eml"

# ---- m04: phishing, fake IT helpdesk, credential link ----
cat > "$BOX/m04-mailbox-full.eml" <<'EML'
Return-Path: <bounce@mbx-quota.test>
Received: from out.mbx-quota.test (out.mbx-quota.test [198.51.100.140])
    by mx1.examplecorp.example (Postfix) with ESMTPS id 4D64F400D5
    for <dana.kim@examplecorp.example>; Mon, 14 Dec 2026 10:12:19 +0000 (UTC)
Received: from helpdesk.examplecorp.example (helpdesk.examplecorp.example [192.0.2.30])
    by out.mbx-quota.test with ESMTP id 77AA01; Mon, 14 Dec 2026 10:12:15 +0000
Authentication-Results: mx1.examplecorp.example;
    spf=pass smtp.mailfrom=mbx-quota.test;
    dkim=none;
    dmarc=fail (p=none) header.from=examplecorp.example
From: "IT Helpdesk" <it-helpdesk@examplecorp.example>
To: <dana.kim@examplecorp.example>
Subject: Your mailbox is 99% full - new mail will be deleted
Date: Mon, 14 Dec 2026 10:12:10 +0000
Message-ID: <quota-5512@out.mbx-quota.test>
MIME-Version: 1.0
Content-Type: text/html; charset=UTF-8

<html><body>
<p>Your mailbox is 99% full. New mail will be deleted from today.</p>
<p>Sign in within 2 hours to get 50 GB more space for free:</p>
<p><a href="http://mbx-quota.test/owa/login">https://mail.examplecorp.example/quota</a></p>
<p>IT Helpdesk</p>
</body></html>
EML

# ---- m05: phishing, CEO fraud with a reply-to trap and malicious attachment ----
{
cat <<'EML'
Return-Path: <priya.nair.cfo@mail-box.test>
Received: from smtp.mail-box.test (smtp.mail-box.test [203.0.113.99])
    by mx1.examplecorp.example (Postfix) with ESMTPS id 5E75A400E9
    for <dana.kim@examplecorp.example>; Mon, 14 Dec 2026 11:30:51 +0000 (UTC)
Authentication-Results: mx1.examplecorp.example;
    spf=pass smtp.mailfrom=mail-box.test;
    dkim=none;
    dmarc=fail (p=none) header.from=examplecorp.example
From: "Priya Nair" <priya.nair@examplecorp.example>
Reply-To: <priya.nair.cfo@mail-box.test>
To: <dana.kim@examplecorp.example>
Subject: Urgent and confidential: supplier payment today
Date: Mon, 14 Dec 2026 11:30:45 +0000
Message-ID: <cfo-urgent-0091@smtp.mail-box.test>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="m05-b"

--m05-b
Content-Type: text/plain; charset=UTF-8

Dana,

I am in a board meeting and cannot talk. We must pay a new supplier
today. The bank details are in the attached secure file. Please keep
this between us until the deal is public, and reply only to this email.

Priya Nair
CFO

EML
part m05-b text/html "$TMP/payment_details.html"
printf -- '--m05-b--\n'
} > "$BOX/m05-urgent-supplier-payment.eml"

# ---- m06: legitimate, internal, clean text attachment ----
{
cat <<'EML'
Return-Path: <ravi.kumar@examplecorp.example>
Received: from mail-int.examplecorp.example (mail-int.examplecorp.example [192.0.2.11])
    by mx1.examplecorp.example (Postfix) with ESMTPS id 6F86B400F3
    for <dana.kim@examplecorp.example>; Mon, 14 Dec 2026 12:02:30 +0000 (UTC)
Authentication-Results: mx1.examplecorp.example;
    spf=pass smtp.mailfrom=examplecorp.example;
    dkim=pass header.d=examplecorp.example;
    dmarc=pass header.from=examplecorp.example
From: "Ravi Kumar" <ravi.kumar@examplecorp.example>
To: <dana.kim@examplecorp.example>
Subject: Team lunch on Friday
Date: Mon, 14 Dec 2026 12:02:25 +0000
Message-ID: <lunch-1218@mail-int.examplecorp.example>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="m06-b"

--m06-b
Content-Type: text/plain; charset=UTF-8

Hi all, the agenda for Friday's lunch is attached. See you there!
Ravi

EML
part m06-b text/plain "$TMP/agenda.txt"
printf -- '--m06-b--\n'
} > "$BOX/m06-team-lunch.eml"

# ---- m07: legitimate, survey vendor, clean HTML attachment ----
{
cat <<'EML'
Return-Path: <hr-surveys@surveys.example>
Received: from mail.surveys.example (mail.surveys.example [192.0.2.40])
    by mx1.examplecorp.example (Postfix) with ESMTPS id 7A97C40104
    for <dana.kim@examplecorp.example>; Mon, 14 Dec 2026 13:20:12 +0000 (UTC)
Authentication-Results: mx1.examplecorp.example;
    spf=pass smtp.mailfrom=surveys.example;
    dkim=pass header.d=surveys.example;
    dmarc=pass header.from=surveys.example
From: "examplecorp HR via Surveys" <hr-surveys@surveys.example>
To: <dana.kim@examplecorp.example>
Subject: Staff survey 2026: 3 minutes, anonymous
Date: Mon, 14 Dec 2026 13:20:08 +0000
Message-ID: <survey-2026-examplecorp@mail.surveys.example>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="m07-b"

--m07-b
Content-Type: text/plain; charset=UTF-8

Hello, HR asked us to run this year's staff survey. The form is
attached, and the same survey is linked on the HR intranet page.

Surveys team

EML
part m07-b text/html "$TMP/survey.html"
printf -- '--m07-b--\n'
} > "$BOX/m07-staff-survey.eml"

n=$(ls "$BOX"/*.eml | wc -l)
[ "$n" -eq 7 ] || { echo "mailbox incomplete: $n mails" >&2; exit 1; }
echo "==> Ready: $n mails in $BOX, $(yara --version 2>/dev/null | sed 's/^/yara /' || echo 'yara missing'), munpack $(command -v munpack >/dev/null && echo installed || echo missing)"

# Licensed to the Apache Software Foundation (ASF) under one
# or more contributor license agreements.  See the NOTICE file
# distributed with this work for additional information
# regarding copyright ownership.  The ASF licenses this file
# to you under the Apache License, Version 2.0 (the
# "License"); you may not use this file except in compliance
# with the License.  You may obtain a copy of the License at
#
#   http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied.  See the License for the
# specific language governing permissions and limitations
# under the License.

# allowlist_send_mail
#
# Sends one plain-text mail: the digest, or word that a run failed. The only
# agent here that sends anything to people.
#
# The digest can name an action with a suspected problem that nobody outside
# has been told about. So it goes only to apache.org addresses, and not to the
# usual public lists. It can't tell whether any other list is public: use a
# private one.
#
# The password goes over TLS with the server's certificate checked, or not at
# all. Connecting is retried; sending is not, because a second try after an
# unclear answer can deliver the mail twice.
#
# Inputs (inputText = JSON object):
#   to        (required) comma-separated addresses
#   from      (required) the sender; with ASF's relay, the account's own address
#   host      (optional) host or host:port, default mail-relay.apache.org:587.
#             Port 465 uses TLS from the start, any other STARTTLS
#   user, password  (optional, both or neither)
#   subject, body   (required unless check is true)
#   check     (optional) true: only check the settings, connect to nothing
#
# Output (outputText = JSON): {sent: [addresses], refused: {address: reason}}
#
# No LLM call.


async def run(input_dict, tools):
    import asyncio
    import json
    import re
    import smtplib
    import ssl
    from email.message import EmailMessage
    from email.policy import SMTP
    from email.utils import formatdate, make_msgid

    AGENT_NAME = "allowlist_send_mail"
    PUBLIC = {"dev", "user", "users", "commits", "issues", "notifications", "announce", "reviews", "builds", "jira"}
    password = ""

    def _err(msg):
        msg = str(msg)
        return {"outputText": json.dumps({"error": msg.replace(password, "<REDACTED>") if password else msg})}

    try:
        try:
            p = json.loads(input_dict.get("inputText") or "")
        except Exception as e:
            return _err(f"inputText must be a JSON object: {e}")
        user, password = (p.get("user") or "").strip(), p.get("password") or ""
        sender = (p.get("from") or "").strip()
        to = [a for a in re.split(r"[,\s]+", p.get("to") or "") if a]
        host, _, port = (p.get("host") or "mail-relay.apache.org:587").strip().partition(":")
        address = re.compile(r"([A-Za-z0-9._+-]+)@((?:[A-Za-z0-9-]+\.)*apache\.org)")
        if not to:
            return _err("no recipient")
        for a in to + [sender]:
            m = address.fullmatch(a)
            if not m:
                return _err(f"{a or '(no sender)'} is not an apache.org address")
            if a in to and m.group(1).lower() in PUBLIC and m.group(2).lower() != "apache.org":
                return _err(f"{a} looks like a public list; the digest can hold private findings")
        if bool(user) != bool(password):
            return _err("give both the mail user and password, or neither")
        if not re.fullmatch(r"[A-Za-z0-9.-]+", host) or not re.fullmatch(r"\d{1,5}", port or "587"):
            return _err("the mail host must be host or host:port")
        port = int(port or 587)
        if p.get("check"):
            return {"outputText": json.dumps({"sent": [], "refused": {}})}
        subject, body = " ".join((p.get("subject") or "").split()), p.get("body") or ""
        if not subject or not body.strip():
            return _err("subject and body are required")

        msg = EmailMessage(policy=SMTP)
        msg["From"], msg["To"], msg["Subject"] = sender, ", ".join(to), subject
        msg["Date"], msg["Message-ID"] = formatdate(), make_msgid(domain="apache.org")
        msg["Auto-Submitted"] = "auto-generated"  # so that out-of-office replies stay away
        msg.set_content(body)

        def _connect():
            ctx = ssl.create_default_context()
            if port == 465:
                return smtplib.SMTP_SSL(host, port, timeout=30, context=ctx)
            s = smtplib.SMTP(host, port, timeout=30)
            try:
                s.starttls(context=ctx)  # raises if the server has no TLS
            except BaseException:
                s.close()
                raise
            return s

        def _send():
            s = _connect()
            try:
                if user:
                    s.login(user, password)
                return s.send_message(msg, from_addr=sender, to_addrs=to)
            finally:
                try:
                    s.quit()
                except Exception:
                    pass  # the mail is already accepted or already failed

        for attempt in range(3):
            try:
                probe = await asyncio.to_thread(_connect)
                probe.close()
                break
            except ssl.SSLCertVerificationError:
                raise
            except (OSError, smtplib.SMTPException) as e:
                if attempt == 2:
                    return _err(f"could not connect to {host}:{port}: {type(e).__name__}: {e}")
                await asyncio.sleep(5 * (attempt + 1))
        refused = await asyncio.to_thread(_send)
        refused = {a: f"{c} {m.decode('utf-8', 'replace') if isinstance(m, bytes) else m}" for a, (c, m) in refused.items()}
        sent = [a for a in to if a not in refused]
        print(f"[{AGENT_NAME}] accepted for {', '.join(sent)}" + (f"; refused: {refused}" if refused else ""), flush=True)
        return {"outputText": json.dumps({"sent": sent, "refused": refused})}
    except Exception as e:
        return _err(f"{type(e).__name__}: {str(e) or '(no message)'}")

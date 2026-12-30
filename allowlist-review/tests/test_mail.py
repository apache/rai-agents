#!/usr/bin/env python3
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

"""When a mail goes out, to whom, and what happens when it can't."""

import json
import smtplib
import ssl

from scenario import World
from fake_runtime import check, done

GOOD = {"mailTo": "private@infra.apache.org", "mailFrom": "guv@apache.org", "smtpUser": "guv", "smtpPassword": "hunter2-secret"}


class Relay:
    """Stands in for smtplib.SMTP and SMTP_SSL."""
    log, box, down, tls, login_error, refuse = [], [], 0, True, None, {}

    def __init__(self, host, port, timeout=None, context=None):
        Relay.log.append(f"connect {host}:{port}" + (" ssl" if context else ""))
        if Relay.down:
            Relay.down -= 1
            raise ConnectionRefusedError("down")

    def starttls(self, context=None):
        assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname
        if not Relay.tls:
            raise smtplib.SMTPNotSupportedError("no STARTTLS")
        Relay.log.append("tls")

    def login(self, user, password):
        Relay.log.append("login")
        if Relay.login_error:
            raise smtplib.SMTPAuthenticationError(535, f"bad password {password}".encode())

    def send_message(self, msg, from_addr, to_addrs):
        Relay.box.append((to_addrs, msg))
        return Relay.refuse

    def quit(self):
        pass

    close = quit


def reset(**kw):
    Relay.log, Relay.box, Relay.down, Relay.tls, Relay.login_error, Relay.refuse = [], [], 0, True, None, {}
    for k, v in kw.items():
        setattr(Relay, k, v)


def main():
    smtplib.SMTP = smtplib.SMTP_SSL = Relay
    OK = {"run.sh": "echo two\n"}

    print("--- when ---")
    reset()
    w = World().bump(OK)
    out = w.orchestrate(**GOOD)
    check("news is mailed", len(Relay.box) == 1 and out["mailed"] == "Mail: accepted for private@infra.apache.org", out["outputText"])
    to, msg = Relay.box[0]
    check("with the digest as plain text", msg["Subject"] == out["email_subject"] and "#10 acme/tool" in msg.get_content()
          and msg.get_content_type() == "text/plain", msg)
    check("marked as automatic", msg["Auto-Submitted"] == "auto-generated" and msg["From"] == "guv@apache.org")
    check("the password went only after TLS", Relay.log.index("tls") < Relay.log.index("login"))
    out = w.orchestrate(**GOOD)
    check("a quiet run sends nothing", len(Relay.box) == 1 and "nothing new" in out["mailed"], out["mailed"])
    w.bump({"run.sh": "echo three\n"}, n=11, tag="v3")
    w.orchestrate(mode="sweep", **GOOD)
    check("a new PR is news again, in sweep mode too", len(Relay.box) == 2)
    w.orchestrate(mode="sweep", **GOOD)
    check("and then quiet", len(Relay.box) == 2)
    w.orchestrate(mode="wildcards", **GOOD)
    w.orchestrate(mode="all", **GOOD)
    check("a wildcards run doesn't make old PRs news", len(Relay.box) == 2, [m["Subject"] for _, m in Relay.box])
    out = World().bump(OK).orchestrate(prNumbers="10", **GOOD)
    check("a run for chosen PRs sends nothing", len(Relay.box) == 2 and "prNumbers" in out["mailed"])
    out = World().bump(OK).orchestrate()
    check("no mailTo, no mail", len(Relay.box) == 2 and not out["run_health"]["degraded"])
    w = World()
    w.gh.repos["private/out"]["meta"]["private"] = False
    w.orchestrate(**GOOD)
    check("a run that stops says so by mail", len(Relay.box) == 3 and "is public" in Relay.box[-1][1].get_content())

    print("--- when it fails ---")
    reset(login_error=True)
    w = World().bump(OK)
    out = w.orchestrate(**GOOD)
    check("a bad login is reported, the report still lands", out["run_health"]["degraded"] and not out["run_health"]["broken"]
          and w.gh.pushed and "FAILED" in out["mailed"], out["outputText"])
    blob = json.dumps(out) + "".join(w.gh.pushed.values())
    check("the password is nowhere in the output", "hunter2" not in blob)
    reset()
    w.orchestrate(**GOOD)
    check("the news comes with the next run", len(Relay.box) == 1)
    reset(tls=False)
    out = World().bump(OK).orchestrate(**GOOD)
    check("no TLS, no password, no mail", "login" not in Relay.log and not Relay.box and "FAILED" in out["mailed"])
    reset(down=2)
    World().bump(OK).orchestrate(**GOOD)
    check("a relay that is briefly down is tried again, one mail", len(Relay.box) == 1)
    reset(refuse={"private@infra.apache.org": (550, b"no")})
    out = World().bump(OK).orchestrate(**GOOD)
    check("a refused recipient is a failure", "FAILED" in out["mailed"] and "550" in out["mailed"], out["mailed"])

    print("--- settings ---")
    reset()
    for label, change, want in (
            ("an address elsewhere", {"mailTo": "x@gmail.com"}, "not an apache.org address"),
            ("a look-alike domain", {"mailTo": "x@evilapache.org"}, "not an apache.org address"),
            ("a public list", {"mailTo": "dev@infra.apache.org"}, "looks like a public list"),
            ("no sender", {"mailFrom": ""}, "no sender"),
            ("a user with no password", {"smtpPassword": ""}, "or neither"),
            ("a placeholder sender", {"mailFrom": "REPLACE WITH"}, "not an apache.org address")):
        w = World().bump(OK)
        out = w.orchestrate(**{**GOOD, **change})
        check(f"{label} stops the run before it starts", want in out["outputText"] and not w.gh.writes and not Relay.log, out["outputText"])
    w = World().bump(OK)
    out = w.orchestrate(mode="mailtest", **GOOD)
    check("mailtest sends one mail and does nothing else", len(Relay.box) == 1 and not w.gh.writes and not w.rt.prompts, out)
    done()


if __name__ == "__main__":
    main()

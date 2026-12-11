#!/usr/bin/env python3
"""Post or update the readability comment on a pull request.

usage: readability_comment.py <pr-number> <markdown-file> <triggered: yes|no>

One comment per pull request, found by the marker on its first line. A
triggered run creates it or replaces its body. A clean run updates an
existing comment to say the findings are resolved and creates nothing when
there was no comment. A failure to post is reported on stderr and returns 1,
so the job log shows it; the readability verdict itself comes from the
report's exit status.
"""

import json
import os
import sys
import urllib.error
import urllib.request

MARKER = "<!-- readability-report -->"


def api(method, url, token, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Authorization", "token " + token)
    req.add_header("Accept", "application/json")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, timeout=30) as resp:
        payload = resp.read()
    return json.loads(payload) if payload else None


def find_comment(base, token):
    page = 1
    while True:
        comments = api("GET", f"{base}/comments?limit=50&page={page}", token)
        if not comments:
            return None
        for comment in comments:
            if comment.get("body", "").startswith(MARKER):
                return comment["id"]
        page += 1


def main():
    if len(sys.argv) != 4:
        print(__doc__, file=sys.stderr)
        return 2
    pr, markdown_path, triggered = sys.argv[1], sys.argv[2], sys.argv[3] == "yes"
    token = os.environ.get("READABILITY_TOKEN") or os.environ.get("FORGEJO_TOKEN")
    server = os.environ.get("FORGEJO_SERVER_URL") or os.environ.get("GITHUB_SERVER_URL")
    repo = os.environ.get("FORGEJO_REPOSITORY") or os.environ.get("GITHUB_REPOSITORY")
    if not token or not server or not repo:
        print("readability: COMMENT NOT POSTED: token, server URL or repository unset",
              file=sys.stderr)
        return 1
    with open(markdown_path, encoding="utf-8") as f:
        body = f.read()

    issue = f"{server}/api/v1/repos/{repo}/issues/{pr}"
    try:
        existing = find_comment(issue, token)
        if existing is not None:
            api("PATCH", f"{server}/api/v1/repos/{repo}/issues/comments/{existing}",
                token, {"body": body})
            print(f"readability: updated comment {existing} on #{pr}")
        elif triggered:
            created = api("POST", f"{issue}/comments", token, {"body": body})
            print(f"readability: posted comment {created['id']} on #{pr}")
    except (urllib.error.URLError, OSError, KeyError, ValueError) as err:
        print(f"readability: COMMENT NOT POSTED on #{pr}: {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

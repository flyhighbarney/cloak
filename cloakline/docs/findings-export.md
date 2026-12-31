# Sending findings to a security platform

Cloak can send its findings (blocked requests, redactions, warnings and
injection scores) to a security platform. Export is off unless you turn it on.

**What this was tested against:** only the small mock platform in
[`internal/export/mock_test.go`](../internal/export/mock_test.go). It has not
been run against any real product or account.

## What your platform must offer

The events use a public format: the
[OCSF 1.4.0 Detection Finding](https://schema.ocsf.io/1.4.0/classes/detection_finding)
class (`class_uid` 2004).

The HTTP interface around them is Cloak's own small contract, not the API of a
particular product. If your platform differs, you need a small adapter between
the two.

| Call | What Cloak sends | What Cloak expects |
|---|---|---|
| `POST <token URL>` | OAuth 2.0 client credentials, HTTP Basic auth | JSON with `access_token` and `expires_in` |
| `POST <base URL>/v1/findings` | One OCSF event, `Authorization: Bearer`, `Idempotency-Key` | 2xx, or 409 if it already has that key |
| `GET <base URL>/v1/findings?page_size=&page_token=` | Bearer token | JSON `{"items": [...], "next_page_token": "..."}` |

The platform must remember idempotency keys. Without that, a lost reply leads
to a second copy of the same finding.

## Setup

1. On the platform, create an API client for the client-credentials grant.
   Give it permission to write findings (and read them, for step 4). Note the
   client ID, the client secret and the token URL.
2. Set these environment variables for the account that runs `cloakline`.
   Keep the secret out of config files and scripts you commit.

   | Variable | Needed | Meaning |
   |---|---|---|
   | `CLOAK_EXPORT_URL` | yes | Base URL of the platform API. Setting it turns export on |
   | `CLOAK_EXPORT_TOKEN_URL` | yes | OAuth token endpoint |
   | `CLOAK_EXPORT_CLIENT_ID` | yes | Client ID |
   | `CLOAK_EXPORT_CLIENT_SECRET` | yes | Client secret |
   | `CLOAK_EXPORT_SCOPE` | no | Scope to request |
   | `CLOAK_EXPORT_QUEUE_DIR` | no | Folder for unsent events. Default: `cloakline/export-queue` in your user config folder |
   | `CLOAK_EXPORT_ALLOW_PRIVATE` | no | `true` if the platform has a private network address (10.x, 192.168.x and so on) |

   Both URLs must use `https`. Plain `http` works only for a loopback address,
   for testing.
3. Restart `cloakline`. The log shows `export.enabled`. If a setting is wrong,
   `cloakline` does not start and says which one.
4. Send a test request that contains a made-up value, for example the sample
   number `078-05-1120`. Then run, in the folder you start `cloakline` from:

   ```
   cloakline -export-list
   ```

   It prints the findings the platform holds, one JSON object per line. The new
   finding must be there, and the made-up number must not.

If `cloakline` runs as a background service or scheduled task, the variables
must be set where that task can see them.

## What one event looks like

| Cloak result | `action_id` | `disposition_id` | `severity_id` |
|---|---|---|---|
| Blocked (data or policy) | 2 Denied | 2 Blocked | 4 High |
| Redacted | 4 Modified | 11 Corrected | 3 Medium |
| Warned, or allowed with an injection score | 1 Allowed | 15 Detected | 2 Low |
| Injection score, then another error | 0 Unknown | 27 Error | 2 Low |

`risk_score` is the injection score. `finding_info.uid` equals the idempotency
key. Cloak's own fields (verdict, finding kinds, rule IDs, request, tenant and
key IDs, endpoint, upstream, model, duration) are under `unmapped`.
"Blocked by policy" includes any policy block, such as a used-up request budget.

## How it works, in simple words

1. Cloak checks a request. It writes a short note about the result: which kinds
   of data it found, not the data itself.
2. If the note is about a problem, Cloak makes an event from it. It never takes
   the error text. It also removes any field that looks like a number, an email
   or a key.
3. The event is saved as a file on disk. Your request does not wait for this.
4. A background worker sends the files, oldest first. It deletes a file only
   after the platform says it has the event.
5. To send, the worker needs a token. It asks for one, uses it, and gets a new
   one shortly before it ends, or when the platform says it is not valid.
6. If the platform is busy, the worker waits as long as the platform asks. If
   the platform is down, it waits longer each time, with some randomness, up to
   one minute. The files stay on disk, also after a restart.
7. Every try for one event carries the same key, so the platform can see that
   it already has it.
8. Cloak talks only to the two hosts you set. It does not follow redirects.

## Limits

- **TLS-inspect mode sends only data-loss findings.** It has no injection
  score. A finding that your policy lets through unchanged is not sent. Turning
  export on does not add these requests to the admin dashboard.
- **The filter looks for shapes.** It cannot know that a word typed into the
  model field is a person's name.
- **Events can be lost** if the process is killed while they are still in
  memory (at most 1024), or if the queue already holds 10,000 events. Drops are
  logged as `export.dropped`.
- **Rejected events** (the platform answered 400, 413, 415 or 422) move to the
  `rejected` folder inside the queue folder. Cloak does not clean that folder.
- **Queue files are not encrypted.**
- One `cloakline` process per queue folder. HTTP proxies are not supported.

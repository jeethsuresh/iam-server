# App feedback

Send feedback policy with the same `POST /backend/register` request that starts app consent. The PKCE, callback URL, and scope fields are unchanged. Add a `feedback` object like this.

```json
{
  "feedback": {
    "maintainer": "@maintainer:example.org",
    "attachments": {
      "image": 8388608,
      "video": 33554432,
      "file": 10485760
    }
  }
}
```

For browser-first `GET /oauth/start` integrations, send the query parameters `feedbackMaintainer`, `feedbackImageMaxBytes`, `feedbackVideoMaxBytes`, and `feedbackFileMaxBytes`. URL-encode the Matrix ID and pass size limits as decimal byte counts.

A Matrix user ID is required for new app registrations. Omit any attachment type the app does not accept. Omitting all limits makes the app description-only. Each report supports one attachment. Limits range from 1 byte to 32 MiB and apply to the uploaded file. Gravitas requires a description of up to 8,000 bytes. Images and videos are checked against common media signatures. Other file formats are accepted when the app enables files.

Gravitas stores the feedback policy with the user's app grant and asks for consent when an app changes its maintainer or attachment policy. The server creates a private feedback conversation for each app origin and maintainer after consent. The configured server administrator owns the conversation. The maintainer receives a Matrix invitation unless they are already the administrator. A remote maintainer needs Matrix federation to be enabled on the Gravitas server.

The migration gives existing Gravitas app origins the maintainer `@jeeth:gravitas.cool` and all three attachment types up to 32 MiB. Existing integrations can keep sending their current login request and use this policy. Other Gravitas deployments use their own administrator for their legacy apps.

## Submission and review

Open **Feedback** to report a bug in a connected app and check its status. An administrator sees pending reports in **Bug reports**, where they can read the description, download the attachment, record internal notes, decline the report, or approve and send it. Rejected reports stay in Gravitas. A delivery failure leaves the report pending for review again. Approved reports go to the app's recorded maintainer, even if the app changes its feedback settings while the report is pending.

An approved report creates an `m.room.message` text event and, when supplied, an `m.image`, `m.video`, or `m.file` message. Both carry `cool.gravitas.feedback.v1` with the report ID, app origin, and version. The reporter's account identity and the administrator's internal note stay in Gravitas. The media URI becomes readable through Matrix after approval, subject to the conversation's event visibility.

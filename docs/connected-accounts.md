# Connected accounts

**Settings → Connected accounts** lets each person connect their own account on GitHub, Gitea or Forgejo, by signing in
with the forge or with a personal access token, and add repositories by ticking them in a list.
([ADR 0030](adr/0030-personal-forge-connections.md))

## Signing in with the forge

When an admin has set up sign-in for a forge (below), **Connect account** offers **Sign in with GitHub**, **Sign in with
Gitea** or **Sign in with Forgejo** ([ADR 0031](adr/0031-sign-in-to-forges.md)):

- **GitHub** shows a short code and a link to GitHub's device page. Open it, sign in to GitHub if asked (with its own second
  factor), enter the code and approve. GarnetOps continues by itself; **Cancel sign-in** stops it.
- **Gitea and Forgejo** open the forge's own sign-in and consent page. After you agree, the forge sends you back to GarnetOps,
  which finishes the connection.

The tokens the forge issues are stored encrypted, renewed by the worker before they expire, and never shown. If a renewal is
refused (for example after you revoked GarnetOps on the forge), the connection says **The sign-in has expired** and offers
**Sign in again**. **Use a personal access token instead** keeps the token form below.

### Setting up sign-in (owners and admins)

**Settings → Connected accounts → Sign-in with a forge → Add forge**, once per forge address:

| Forge | On the forge | In GarnetOps |
| --- | --- | --- |
| GitHub, GitHub Enterprise Server | Create a **GitHub App** (Settings → Developer settings → GitHub Apps). Permissions: **Metadata**, **Contents** and **Pull requests** set to **Read**, nothing else. No webhook. **Enable Device Flow** on. Install the App for the accounts and organisations whose repositories people should see. To let people open fix pull requests in their name (below), set **Contents** and **Pull requests** to **Read and write** instead. To let people register scan-on-push webhooks with their account (below), also set **Webhooks** (a repository permission) to **Read and write**. | Client ID and a client secret (needed to renew tokens). |
| Gitea, Forgejo | Create an **OAuth2 application** (Settings → Applications) with the **redirect address** GarnetOps shows (`<PUBLIC_URL>/settings/accounts/callback`). | Client ID, and the client secret for a confidential client. |

The client secret is stored encrypted and only the worker uses it; it is never shown again. Removing a forge stops new
sign-ins; connections made with it keep working until their token has to be renewed.

Adding a forge here connects nobody's account, the admin's included: it only makes **Sign in with …** possible. As long as
your own account on a forge set up this way is not connected, Connected accounts and **Add repository** say so and offer
**Sign in with …** for it in one click.

## Connecting an account with a token

Members, admins and owners can connect accounts; viewers cannot. Choose **Connect account**, then:

| Field | What to enter |
| --- | --- |
| Forge | GitHub (github.com or GitHub Enterprise Server), Gitea or Forgejo. |
| Address of the forge | The address you open in the browser, for example `https://github.com` or `https://git.example.lan`. Only https. |
| API address (Advanced) | Only for a forge whose API is not at `https://api.github.com`, `<address>/api/v3` (GitHub Enterprise Server) or `<address>/api/v1` (Gitea, Forgejo). |
| Personal access token | A token of your own account, read access only (below). |

What the token needs:

- **GitHub:** a fine-grained personal access token with **Metadata: Read** and **Contents: Read** for the repositories you
  want to monitor. A classic token with `repo` also works, but it can do more than GarnetOps needs; the connection says so.
- **Gitea and Forgejo:** a token with **read:repository** and **read:user**.

Connecting needs a recent sign-in (you may be asked to confirm it is you). The token is stored encrypted, only the worker
opens it, and it is never shown again. Nobody else can see or use your connection, admins included. **Replace token** stores
a new one and deletes the old one; **Remove** deletes it.

After you connect, the worker checks the token and lists the repositories your account can see (at most 2,000). The
connection then shows the account name and how many repositories it lists. **Refresh list** asks again, for example after
you created a repository. A failed check shows a short reason, such as "The forge refused the token".

The worker connects only to the address you entered, over https with certificate checks, without following redirects, and
refuses addresses such as `localhost` or cloud metadata addresses, as for fix pull requests ([fix-prs.md](fix-prs.md)).

## Choosing repositories

There are two ways to the list: **Choose repositories** next to the account in Settings → Connected accounts, and **Add
repository** on the Repositories page, which offers **Choose from** with each of your connected accounts at the top. If you
type the address of a repository on the forge of one of your accounts there, the dialog points to that account's list too:
choosing it from the list uses the account's token, so no separate token or deploy key is needed.

**Choose repositories** opens the list with a checkbox per repository, a filter, and **Add**. Repositories that are already
monitored are marked and cannot be added twice. Each added repository:

- is cloned with your connection's token, read only, from the address you connected (for example
  `https://git.example.com/team/app.git`), whatever internal address the forge reports for it;
- is **private**: only you see it, its findings, scans, packages, statistics and early warnings;
- is scanned at once, and every night with all others.

## Private repositories and sharing

A private repository shows **Private** in the repository list and on its page. Other people, admins included, do not see it
anywhere: not in lists, counts, statistics, search, exports or notification channels. Your own notifications still tell you
about it.

To let the organisation see it, open the repository and choose:

- **Share with the organisation** (owners and admins): shared at once;
- **Ask to share** (members): owners and admins see the request on the **Repositories** page, with the repository's name and
  who asks, and share or decline it.

Admins can make a shared repository that came from a connected account private again for its owner (**Make private again**).
Sharing and every decision are in the audit log.

## Fix pull requests in your name

A connection is read-only for GarnetOps until you switch on **Pull requests** for it. GarnetOps can then open fix pull
requests in your name with this account, when you ask for one on the Fix proposals page ([fix-prs.md](fix-prs.md),
[ADR 0039](adr/0039-fix-pull-requests-through-connected-accounts.md)): it creates a branch `garnetops/fix-…`, commits the one
changed manifest to it and opens a pull request. It never merges, approves or pushes to the default branch.

**Pull requests** on a connection opens a dialog that lists exactly that. Switching on needs a sign-in from the last ten
minutes and your confirmation; switching off needs neither. Only you can switch it, for your own connections; both are in
the audit log. What the token needs:

| Connection | Write access |
| --- | --- |
| GitHub, signed in | A GitHub App has no scopes: an admin gives the App **Contents: Read and write** and **Pull requests: Read and write** (below). Your own permission on the repository still decides. |
| Gitea, Forgejo, signed in | Signing in asks for read access only. The dialog offers **Sign in with write access**, which signs in again asking for `write:repository read:user`; then switch pull requests on. |
| Personal access token | GitHub: **Contents** and **Pull requests** set to **Read and write** for the repositories you want to fix. Gitea, Forgejo: the scope **write:repository**. |

Before every pull request the worker asks the forge whether the token may push to the repository and refuses otherwise.
**Replace token**, or signing in again without write access to Gitea or Forgejo, switches pull requests off again. A
token that can do more than it needs keeps its warning.

## Scan on push through your account

GarnetOps can create the scan-on-push webhook of a repository in the forge with your connection, instead of you copying
address and secret ([scan-on-push.md](scan-on-push.md), [ADR 0045](adr/0045-scan-on-push.md)): **Switch on and register in
*forge*** on the repository page, or **Scan on push for all of them** when you choose repositories from this connection.
Each time is your own explicit action with a recent sign-in; the **Pull requests** switch is not needed. What the token needs:

| Connection | To create a webhook |
| --- | --- |
| GitHub, signed in | The GitHub App needs **Webhooks: Read and write** (a repository permission, set by an admin, above), and you need admin rights on the repository. |
| Gitea, Forgejo, signed in | Write access: **Sign in with write access** in the **Pull requests** dialog first (`write:repository`). You need admin rights on the repository. |
| Personal access token | GitHub: **Webhooks: Read and write** for the repository. Gitea, Forgejo: the scope **write:repository**. You need admin rights on the repository. |

When scan on push is switched off or replaced, GarnetOps removes the webhook it created, with the same connection. If you
removed the connection (or the repository) first, remove the webhook in the forge yourself; it only reaches an address that
answers nobody.

## Removing a connection, leaving the organisation

**Remove** deletes the connection and its token. Tick **Also remove the private repositories I added through it** to delete
those repositories with their findings too. Shared repositories always stay; until someone gives them another credential,
their scans fail with "The connected account this repository was added through was removed".

When an admin removes a person from the organisation, that person's connections and private repositories are deleted with
the membership.

## API

`GET /api/v1/forge-connections`, `POST /api/v1/forge-connections`, `PUT /api/v1/forge-connections/{id}/token`,
`POST /api/v1/forge-connections/{id}/refresh`, `PUT /api/v1/forge-connections/{id}/pull-requests` (`{ enabled,
acknowledged }`), `GET` and `POST /api/v1/forge-connections/{id}/repositories`,
`DELETE /api/v1/forge-connections/{id}?removeRepositories=0|1`; sharing: `POST /api/v1/repositories/{id}/share`,
`POST /api/v1/repositories/{id}/unshare`, `GET /api/v1/share-requests`, `POST /api/v1/share-requests/{id}/approve|decline`.
Repository objects carry `visibility` (`organization` or `private`), `mine` and `shareRequested`. Signing in:
`GET`, `POST`, `PATCH`, `DELETE /api/v1/forge-apps` (owners and admins), `GET /api/v1/forge-apps/available`,
`POST /api/v1/forge-sign-in` (`write: true` asks Gitea and Forgejo for `write:repository`), `GET` and
`DELETE /api/v1/forge-sign-in/{id}`, `POST /api/v1/forge-sign-in/callback`. Connections carry `pullRequests`,
`pullRequestsAt`, `writeScope` and `needsWriteSignIn`. `POST /api/v1/forge-connections/{id}/repositories` takes
`scanOnPush: true` to register a scan-on-push webhook on every repository it adds; each created entry says `registering`.

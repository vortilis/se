---
version: "3.0"
effectiveDate: "2026-12-30"
---

VorPilot Server and vorpf are source-available under the
[Elastic License 2.0](https://www.elastic.co/licensing/elastic-license). You need nothing
else to run them: a hub without a license key works with every feature, for up to 10 people
at a time. Once a day it asks us whether a newer version exists; you can turn that off.

These terms are for those who take a license key. By getting or entering a key, or an
air-gapped license file, you accept them for the organization that runs the hub. They add to
the Elastic License 2.0 and change nothing in it.

"We" are the VorPilot project, an independent software project based in Gijón, Spain:
[support@vortilis.com](mailto:support@vortilis.com).

## 1. The key

- A key raises the number of people who can use a hub at the same time, to the number it
  carries. One person counts once, whatever they use: the web app, a port forward or kubectl
  through the hub. Without a key a kubectl lease lasts at most 72 hours.
- VorPilot Server is in beta and free until February 28, 2028. The beta may be extended. A free key
  costs nothing and never turns into anything you pay for.
- A key is for one hub of your organization. Don't share, publish or resell it.
- An administrator gets a free key in the hub, under **Admins area → License**. It is valid
  for that hub until the date it carries. We remove it when the hub has not contacted us for
  90 days; while we issue free keys, the hub can get one again.
- Air-gapped licenses are not generally available during the beta. If you can't do without
  one, write to [support@vortilis.com](mailto:support@vortilis.com). It is a file made for one
  cluster and namespace; if either changes, you need a new file.

## 2. When a key ends

The hub keeps the key's number of people for 14 more days, then works as a hub without a key.
If we withdraw a key, or it is activated on another hub, there are no 14 days: the number
changes at the hub's next check. Nobody is signed out and nothing is deleted. While more people
use the hub than it allows, no one else can join them.

We may withdraw a key that is shared, resold or used to get around the number of people.

## 3. What we receive

- **The update check:** once a day, with or without a key, the hub's version and whether it has
  a license key in force. No hub ID, and we don't keep the address it came from: we count how
  many hubs run each version. If there is no answer, the hub asks again in an hour. The answer
  may also carry our announcements, which only administrators see. To turn it off, set
  `scout.config.updateCheck` to `false` in the chart. A hub with an air-gapped license doesn't
  make this check.
- **When you get a key in the hub:** the hub's ID and the version of these terms. No email
  address and no name. For an air-gapped license, which you ask for by email: your address,
  the organization if you name it, and the hub's ID.
- **License checks:** the key and the hub's ID, when the key is entered or removed, when the
  hub starts and about every two days; more often once the key has ended or while we have not
  confirmed it. Without contact with us the hub keeps the key's number of people for 14 days.
  An air-gapped license sends nothing.
- **The hub's ID** (HWID on the License tab) is a one-way hash of the cluster's identity in
  Kubernetes and the name of the hub's namespace. It identifies a hub, not a person.
- **The hub's version** also comes with each request about a key, so that we know which
  versions are in use. The number of people a key allows never depends on it.
- **What we keep:** the key and, if you got it in the hub, the version of these terms you
  accepted and when; for an air-gapped license, while it is active, your address and the
  organization; the hub's ID with the dates we first and last heard from the hub and the version
  it had last; and for two years a log of when a key was issued, entered, removed or refused. We
  don't keep the address a request came from.

We never receive your kubeconfigs, resources, endpoints or credentials, nor who your users are.
The [Privacy Policy](https://vortilis.com/legal) covers the website and email too.

## 4. No warranty

The key and the license service are provided "as is", without warranty of any kind. As far as
the law allows, we are not liable for damages arising from them. Nothing here limits liability
or consumer rights that the law does not let us limit.

## 5. Changes and law

If the terms change, we'll announce it well in advance. New terms apply to keys issued after
them; a key you already have keeps the terms you accepted until it ends. The exception is a key
issued before version 3.0 of these terms: it follows them once the hub runs version 0.21.0 or
later. Spanish law governs these terms, and the courts of Spain decide disputes, except where
consumer law gives you your own. The English text governs.

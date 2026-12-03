# Licence

What you may do with this repository's code, and what the parts of it that are not Liminal's ask of you.

## This repository's code

Everything in this repository that Liminal's authors wrote (its code, tests, test data and documents: all of it but
what the next section names) is under the BSD Zero Clause License (0BSD, SPDX `0BSD`). Its full text is in
[LICENSE](LICENSE). In short: you may use, copy, change and pass it on for any purpose, with or without a fee, with no
conditions at all, not even keeping a notice. It comes with no warranty of any kind.

The copyright holder may release future versions under a stricter licence. Every version already released stays under
0BSD for good: what you have under 0BSD, you keep under 0BSD. Contributions from outside are accepted only under 0BSD,
on terms that keep that freedom for the holder.

## Third-party parts in this repository

None.

The plugin names its icon (`vultr`, Vultr's V); the drawing is in liminal-libs' `icons.js`, not here, and liminal-libs'
LICENSE.md says what applies to makers' marks drawn as icons (each maker's trademark rules: a mark names the product and
implies no endorsement).

## Dependencies (installed, not included)

What pip installs with this package. None of it is in this repository.

- **liminal-libs** (`>=1.49.9`, pcxmac-dev/liminal-libs): Liminal's own library, under 0BSD (decision D21). Its own
  dependencies and their licences are listed in its LICENSE.md.

For the tests only (the `dev` extra, never installed with the plugin): pytest (MIT). The CI workflow
(`.github/workflows/ci.yml`) runs on GitHub with GitHub's `actions/checkout` and `actions/setup-python` (both MIT):
build-time only, never shipped.

All of these are notice-only at most: whoever redistributes one of them keeps its licence and copyright notices with it.
None asks more than that.

## Software and services it drives

- **Vultr's API v2** (api.vultr.com): your account read, the free changes you confirm made, and Dynamic DNS records
  kept, with your own API key. Vultr's Terms of Service (https://www.vultr.com/legal/tos/) apply to that account; the
  API's own conditions: not read here, to confirm.

You use the service with your own account and key, kept through the Liminal login, under the terms you accepted with the
provider. Those terms bind your use of the service; they place no condition on Liminal's code.

Liminal's master licence summary: https://github.com/pcxmac-dev/liminal/blob/main/LICENSES.md

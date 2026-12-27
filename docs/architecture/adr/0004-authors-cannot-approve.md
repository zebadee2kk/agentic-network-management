# ADR-0004: Authors cannot approve their own proposals

- Status: Proposed
- Date: 2026-12-27

## Context

Human approval is meant to be a second opinion. Until now only local mode refused an approval from the requester, and nobody recorded who revised a proposal. Someone could rewrite another person's request and then approve their own version. The local mode check also compared a name that comes from a setting, so changing the setting got round it.

## Decision

- Whoever requested a proposal, or revised any version of it, is an author. An author cannot approve it, under any login provider. An author can reject it.
- Every revision is stored in `action_proposal_revisions` with the reviser's provider, id and roles, and the digests before and after.
- Proposals store the provider that named the requester.
- Two callers are the same person if their ids match, even across providers. All local callers are the same person.
- Revisions and approvals lock the proposal row, so they cannot overlap.
- The API tells the UI whether the caller is an author. The UI does not repeat the rule.

## Consequences

- A proposal that needs approval needs two people. A team with one approver cannot approve that person's own requests.
- Someone who revises a proposal gives up the right to approve it, even after a later revision by someone else.
- Two different people with the same id at two providers would be treated as one. That refuses too much, never too little.
- Someone who requests an action in local mode and later signs in through another provider is not recognised as the same person. Reject open proposals before changing provider.

## Left open

The choice of login provider. Whichever is chosen must supply an id that never changes and is never reused, such as the OpenID Connect issuer plus `sub`, and not an email address or user name. This rule is only as strong as that id.

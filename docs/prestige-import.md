# Prestige imports from Whitepages

Set `PRESTIGE_IMPORT_TOKEN` to the same dedicated random secret on the two
servers (at least 32 characters). Set `AGENT_CENTER_URL` to the public HTTPS
origin of Agent Center on Whitepages. No administrator password is needed.
Without a configured secret the receiver returns 404.

Whitepages admins review newly purchased contacts before approving the
transfer. The server endpoint `POST /integrations/whitepages/prestige`
accepts only the dedicated bearer token. The preview checks numbers and
resolves the current agent for each of the six Prestige List Custom IDs.
The receiving agent must own more than half of the list's assigned records.
Unassigned leads do not count. The preview shows split assignments and stops
if there is no majority. Multiple lists may share an agent.

The import checks the roster and phones again and only inserts new leads.
It alternates among the six lists starting with the fewest prior automated
imports. Each record includes `whitepagesBatch` for reconciliation and
`whitepagesPhones` to prevent simultaneous imports of the same number.
The first import creates a sparse unique index on that field. Legacy records
and other upload paths are checked by phone without changing them.

An interrupted insert can leave some records saved. Refresh the preview to
see existing numbers before approving any remainder. Disable future imports
by removing the token and restarting the service.

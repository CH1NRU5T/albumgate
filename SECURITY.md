# Security

## Reporting a problem

Please use "Report a vulnerability" on this repository's Security tab, not a public issue.

## What albumgate protects

It decides who can open an Ente public link. It is built to stop:

- **Forwarded or leaked links.** The link alone is not enough; the visitor must prove an approved email address.
- **People you removed.** Every request checks the current list.
- **Requests that try to skip the check.** Public link routes are listed one by one, and anything unknown or ambiguous near them is refused.
- **Guessed codes.** A code lasts 10 minutes and allows 5 tries. After 15 wrong codes in a day, an address cannot use codes until the day has passed.
- **Other websites acting for a signed-in visitor.** Changes are accepted only from albumgate's own pages.

Refusals look the same whether or not an album exists.

## What it does not protect

- **Copies.** An approved person can save photos or share them another way. Photos already in their browser's cache stay visible to them.
- **Photo storage addresses.** Ente hands out temporary storage addresses. Anyone who has one can use it until it expires, but the file is still encrypted.
- **Joined albums.** If a link allows joining, a person who joined with an Ente account keeps access after you remove their email. Joining is off by default in Ente.
- **Another way to reach museum.** If museum is public somewhere else, albumgate can be bypassed. Run `albumgate selftest`, and also try the address from mobile data.
- **A compromised server, mailbox or identity provider.** Whoever reads an approved person's mail can sign in as them.
- **Links you have not added**, if you set `ALBUMGATE_UNREGISTERED_LINKS=allow`.

## What is stored

In `/data`, readable only by albumgate:

- hashes of link tokens and sign-in sessions, never the originals
- link names, allowed addresses, and the public half of passkeys
- the access log: time, email address, IP address and album. It is kept for 90 days by default.

The album key after `#` is removed in the browser on the admin page. On the command line, albumgate discards it straight away and never stores it.

Link tokens are short, so someone who steals the database could work them out from the hashes. They would still need the album key, which albumgate never has, and an approved sign-in.

## Shared host names

Cookies ignore port numbers. If another service runs on the same host name, such as photo storage on port 10000, it receives albumgate's sign-in cookie. Only run services you trust there.

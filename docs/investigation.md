# Walking through the sample alert

This walkthrough uses `examples/auth.log`, a made-up log for this project. There's no real account or live system behind it.

Run `python ssh_triage.py examples/auth.log --format json`. You'll get nine parsed login events and one unrelated SSH message. The first thing to look at is the five failures for `admin`, all from `203.0.113.20` on `lab-server`, between 08:01:00 and 08:03:00 UTC. Those are lines 2 through 6. They fit inside the five-minute window, so line 6 brings the count to five and triggers the first alert.

Then, at 08:03:10 UTC, line 7 shows a successful password login for the same host, address and username. The five failures still fit inside the window counted back from that login, which is why the second alert includes lines 2 through 7. So we have the sequence, but we still don't know who was using that address or whether the account owner expected the login.

There's also an earlier public-key login for `analyst`, but that's a different account and address. The two later IPv6 failures belong to `operator` and are six minutes apart, so they can't count towards the threshold together. Keeping those ordinary events in the sample makes it easier to check what the tool picks up and what it leaves alone.

## What to check next

1. Check the host's clock and whether the exported log is complete. Keep the source log and its hash before making more copies for analysis.
2. Ask the account owner if they expected this login, using a contact route you already trust. Check whether the address matches an approved access route or is shared by several people.
3. Look at session activity, privilege changes and other login events around the same time. The successful login message only tells us part of what happened.
4. If other evidence points to unauthorized access, follow the organization's response process to contain access and preserve evidence.

For this sample, we can say there were **repeated failures followed by a successful login**. We can't say the account was compromised from these lines alone. We'd need more evidence for that.

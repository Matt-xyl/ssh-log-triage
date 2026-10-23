# Following the sample alert

This is a worked example using `examples/auth.log`, which was written for this project. No live system or real account was investigated.

Run `python ssh_triage.py examples/auth.log --format json`. There are nine parsed authentication events and one unrelated SSH message. Five failures for `admin` come from `203.0.113.20` on `lab-server`, from 08:01:00 to 08:03:00 UTC. Lines 2 through 6 contain those failures. Since the failures fit inside the five-minute window, line 6 reaches the threshold and produces the first alert.

Line 7 records a successful password login for the same host, address and username at 08:03:10 UTC. The five failures are still inside the window measured from that success, so the second alert includes lines 2 through 7. Those lines give us the sequence of events. They do not tell us who was using the address or whether the account owner expected the login.

The earlier public-key login for `analyst` is a separate account and address. The two later IPv6 failures belong to `operator`; they are six minutes apart, so they cannot reach the threshold together. These ordinary events are included to make the report easier to check against the complete sample.

## What an analyst would check next

1. Confirm the host's clock and the completeness of the exported log. Preserve the source log and its hash before making further copies for analysis.
2. Ask the account owner whether this login was expected, using a known contact route. Compare the address with approved access routes and check whether several people share it.
3. Review session activity, privilege changes and nearby authentication events on the host. A successful login needs context beyond its authentication message.
4. If other evidence supports unauthorized access, follow the organization's response process to contain access and preserve evidence.

For this sample, the supported finding is **repeated failures followed by a successful login**. The account's compromise remains unconfirmed. That is where the available evidence stops.

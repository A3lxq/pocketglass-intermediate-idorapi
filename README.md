# Pocketglass -- DriftwoodPay Business (IDOR + Weak JWT)

![banner](banner.jpeg)

**Difficulty: Intermediate tier.** Third box of **Pocketglass**.
The business app signs its own offline-mode session JWTs with a secret
that ships inside the APK's resources, and the backend's invoice
endpoint never checks the caller actually owns the invoice ID it's
given. Decompile the app, pull the signing secret, enumerate invoice
IDs, then forge roles in the JWT itself to escalate from customer to
vendor to admin. 10 real flags, no decoys.
